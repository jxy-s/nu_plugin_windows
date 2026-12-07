use std::ffi::c_void;

use nu_protocol::{Span, Value, record};
use windows::Win32::Foundation::{
    CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_REVOKED, CERT_E_UNTRUSTEDROOT,
    CRYPT_E_SECURITY_SETTINGS, CloseHandle, FILETIME, GENERIC_READ, HANDLE, TRUST_E_BAD_DIGEST,
    TRUST_E_EXPLICIT_DISTRUST, TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_NOT_TRUSTED,
};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_FIND_SUBJECT_CERT, CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
    CERT_QUERY_OBJECT_FILE, CERT_SHA1_HASH_PROP_ID, CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM,
    CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext,
    CertGetCertificateContextProperty, CertGetNameStringW, CryptMsgClose, CryptMsgGetParam,
    CryptQueryObject, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
    WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_REVOKE_WHOLECHAIN,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, OPEN_EXISTING,
};
use windows::core::PCWSTR;

use crate::win_util::{AlignedBuf, filetime_to_value, from_wide_slice, to_wide};

pub struct SignatureInfo {
    pub status: &'static str,
    pub status_code: i32,
    pub signed_by: &'static str,
    pub catalog_path: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub thumbprint: Option<String>,
    pub not_before: Option<FILETIME>,
    pub not_after: Option<FILETIME>,
}

impl SignatureInfo {
    pub fn to_nu_value(&self, span: Span) -> Value {
        let opt_str = |o: &Option<String>| match o {
            Some(s) => Value::string(s.clone(), span),
            None => Value::nothing(span),
        };
        let not_before_val = match self.not_before {
            Some(ft) => filetime_to_value(ft, span),
            None => Value::nothing(span),
        };
        let not_after_val = match self.not_after {
            Some(ft) => filetime_to_value(ft, span),
            None => Value::nothing(span),
        };

        Value::record(
            record! {
                "valid" => Value::bool(self.status == "valid", span),
                "status" => Value::string(self.status, span),
                "status_code" => Value::string(format!("{:#010X}", self.status_code as u32), span),
                "signed_by" => Value::string(self.signed_by, span),
                "subject" => opt_str(&self.subject),
                "issuer" => opt_str(&self.issuer),
                "thumbprint" => opt_str(&self.thumbprint),
                "not_before" => not_before_val,
                "not_after" => not_after_val,
                "catalog_path" => opt_str(&self.catalog_path),
            },
            span,
        )
    }
}

fn trust_status_label(code: i32) -> &'static str {
    if code == 0 {
        "valid"
    } else if code == TRUST_E_NOSIGNATURE.0 {
        "unsigned"
    } else if code == TRUST_E_BAD_DIGEST.0 {
        "bad_digest"
    } else if code == TRUST_E_EXPLICIT_DISTRUST.0 {
        "distrusted"
    } else if code == TRUST_E_SUBJECT_NOT_TRUSTED.0 {
        "not_trusted"
    } else if code == CERT_E_EXPIRED.0 {
        "expired"
    } else if code == CERT_E_REVOKED.0 {
        "revoked"
    } else if code == CERT_E_UNTRUSTEDROOT.0 || code == CERT_E_CHAINING.0 {
        "untrusted_root"
    } else if code == CRYPT_E_SECURITY_SETTINGS.0 {
        "blocked_by_policy"
    } else {
        "invalid"
    }
}

fn verify_embedded(path_wide: &[u16], check_revocation: bool) -> i32 {
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path_wide.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let (revoke_flags, prov_flags) = if check_revocation {
        (WTD_REVOKE_WHOLECHAIN, WINTRUST_DATA_PROVIDER_FLAGS(0))
    } else {
        (WTD_REVOKE_NONE, WTD_CACHE_ONLY_URL_RETRIEVAL)
    };

    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: revoke_flags,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: prov_flags,
        ..Default::default()
    };

    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            windows::Win32::Foundation::HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast::<c_void>(),
        )
    };

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            windows::Win32::Foundation::HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast::<c_void>(),
        );
    }

    status
}

/// Fallback for Windows OS binaries whose Authenticode signature lives in a system `.cat` catalog.
fn verify_catalog(path_wide: &[u16], check_revocation: bool) -> Option<(i32, String)> {
    let file = unsafe {
        CreateFileW(
            PCWSTR(path_wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()?
    };

    struct FileGuard(HANDLE);
    impl Drop for FileGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }
    let _file_guard = FileGuard(file);

    let mut cat_admin = 0isize;
    let sha256 = to_wide("SHA256");
    let ok = unsafe {
        CryptCATAdminAcquireContext2(&mut cat_admin, None, PCWSTR(sha256.as_ptr()), None, Some(0))
    };
    if ok.is_err() {
        return None;
    }

    struct CatAdminGuard(isize);
    impl Drop for CatAdminGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CryptCATAdminReleaseContext(self.0, 0);
            }
        }
    }
    let _admin_guard = CatAdminGuard(cat_admin);

    let mut hash_len = 0u32;
    let _ = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(cat_admin, file, &mut hash_len, None, Some(0))
    };
    if hash_len == 0 {
        return None;
    }

    let mut hash = vec![0u8; hash_len as usize];
    unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            cat_admin,
            file,
            &mut hash_len,
            Some(hash.as_mut_ptr()),
            Some(0),
        )
        .ok()?;
    }

    let cat_info_handle =
        unsafe { CryptCATAdminEnumCatalogFromHash(cat_admin, &hash, Some(0), None) };
    if cat_info_handle == 0 {
        return None;
    }

    let mut cat_info = CATALOG_INFO {
        cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
        wszCatalogFile: [0u16; 260],
    };
    let got_info = unsafe { CryptCATCatalogInfoFromContext(cat_info_handle, &mut cat_info, 0) };
    unsafe {
        let _ = CryptCATAdminReleaseCatalogContext(cat_admin, cat_info_handle, 0);
    }
    if got_info.is_err() {
        return None;
    }

    let cat_path = from_wide_slice(&cat_info.wszCatalogFile);
    let member_tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
    let member_tag_wide = to_wide(&member_tag);

    let mut wtd_cat = WINTRUST_CATALOG_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: PCWSTR(cat_info.wszCatalogFile.as_ptr()),
        pcwszMemberTag: PCWSTR(member_tag_wide.as_ptr()),
        pcwszMemberFilePath: PCWSTR(path_wide.as_ptr()),
        hMemberFile: file,
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: hash.len() as u32,
        hCatAdmin: cat_admin,
        ..Default::default()
    };

    let (revoke_flags, prov_flags) = if check_revocation {
        (WTD_REVOKE_WHOLECHAIN, WINTRUST_DATA_PROVIDER_FLAGS(0))
    } else {
        (WTD_REVOKE_NONE, WTD_CACHE_ONLY_URL_RETRIEVAL)
    };

    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: revoke_flags,
        dwUnionChoice: WTD_CHOICE_CATALOG,
        Anonymous: WINTRUST_DATA_0 {
            pCatalog: &mut wtd_cat,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: prov_flags,
        ..Default::default()
    };

    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            windows::Win32::Foundation::HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast::<c_void>(),
        )
    };

    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            windows::Win32::Foundation::HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast::<c_void>(),
        );
    }

    Some((status, cat_path))
}

struct CertMetadata {
    subject: Option<String>,
    issuer: Option<String>,
    thumbprint: Option<String>,
    not_before: Option<FILETIME>,
    not_after: Option<FILETIME>,
}

fn extract_signer_cert(file_path_wide: &[u16]) -> Option<CertMetadata> {
    let mut store = HCERTSTORE::default();
    let mut msg: *mut c_void = std::ptr::null_mut();

    unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            file_path_wide.as_ptr().cast::<c_void>(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            None,
            None,
            None,
            Some(&mut store),
            Some(&mut msg),
            None,
        )
        .ok()?;
    }

    struct CryptoGuards {
        store: HCERTSTORE,
        msg: *mut c_void,
    }
    impl Drop for CryptoGuards {
        fn drop(&mut self) {
            unsafe {
                if !self.msg.is_null() {
                    let _ = CryptMsgClose(Some(self.msg));
                }
                if !self.store.0.is_null() {
                    let _ = CertCloseStore(Some(self.store), 0);
                }
            }
        }
    }
    let _guards = CryptoGuards { store, msg };

    let mut signer_len = 0u32;
    unsafe {
        CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, None, &mut signer_len).ok()?;
    }
    let mut signer_buf = AlignedBuf::new_bytes(signer_len as usize);
    unsafe {
        CryptMsgGetParam(
            msg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            Some(signer_buf.as_mut_ptr().cast::<c_void>()),
            &mut signer_len,
        )
        .ok()?;
    }

    let signer_info = unsafe { &*signer_buf.as_ptr().cast::<CMSG_SIGNER_INFO>() };
    let mut cert_info = CERT_INFO {
        Issuer: signer_info.Issuer,
        SerialNumber: signer_info.SerialNumber,
        ..Default::default()
    };

    let cert_ctx = unsafe {
        CertFindCertificateInStore(
            store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_CERT,
            Some((&mut cert_info as *mut CERT_INFO).cast::<c_void>()),
            None,
        )
    };
    if cert_ctx.is_null() {
        return None;
    }

    struct CertGuard(*const CERT_CONTEXT);
    impl Drop for CertGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CertFreeCertificateContext(Some(self.0));
            }
        }
    }
    let _cert_guard = CertGuard(cert_ctx);

    let subject = cert_name_string(cert_ctx, 0);
    let issuer = cert_name_string(cert_ctx, 1); // CERT_NAME_ISSUER_FLAG = 1
    let thumbprint = cert_thumbprint(cert_ctx);

    let (not_before, not_after) = unsafe {
        let info = (*cert_ctx).pCertInfo;
        if info.is_null() {
            (None, None)
        } else {
            (Some((*info).NotBefore), Some((*info).NotAfter))
        }
    };

    Some(CertMetadata {
        subject,
        issuer,
        thumbprint,
        not_before,
        not_after,
    })
}

fn cert_name_string(cert: *const CERT_CONTEXT, flags: u32) -> Option<String> {
    let mut buf = vec![0u16; 512];
    let len = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            flags,
            None,
            Some(&mut buf),
        )
    };
    if len <= 1 {
        return None;
    }
    Some(from_wide_slice(&buf[..(len as usize - 1)]))
}

fn cert_thumbprint(cert: *const CERT_CONTEXT) -> Option<String> {
    let mut len = 0u32;
    unsafe {
        CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, None, &mut len).ok()?;
    }
    let mut buf = vec![0u8; len as usize];
    unsafe {
        CertGetCertificateContextProperty(
            cert,
            CERT_SHA1_HASH_PROP_ID,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            &mut len,
        )
        .ok()?;
    }
    Some(buf.iter().map(|b| format!("{b:02X}")).collect())
}

pub fn verify_authenticode(path: &str, check_revocation: bool) -> SignatureInfo {
    const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001u32 as i32;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003u32 as i32;

    let path_wide = to_wide(path);
    let embedded_status = verify_embedded(&path_wide, check_revocation);

    if embedded_status == TRUST_E_NOSIGNATURE.0
        || embedded_status == TRUST_E_SUBJECT_FORM_UNKNOWN
        || embedded_status == TRUST_E_PROVIDER_UNKNOWN
    {
        if let Some((cat_status, cat_path)) = verify_catalog(&path_wide, check_revocation) {
            let cat_wide = to_wide(&cat_path);
            let meta = extract_signer_cert(&cat_wide);
            let (subject, issuer, thumbprint, not_before, not_after) = match meta {
                Some(m) => (m.subject, m.issuer, m.thumbprint, m.not_before, m.not_after),
                None => (None, None, None, None, None),
            };
            return SignatureInfo {
                status: trust_status_label(cat_status),
                status_code: cat_status,
                signed_by: "catalog",
                catalog_path: Some(cat_path),
                subject,
                issuer,
                thumbprint,
                not_before,
                not_after,
            };
        }

        return SignatureInfo {
            status: "unsigned",
            status_code: embedded_status,
            signed_by: "none",
            catalog_path: None,
            subject: None,
            issuer: None,
            thumbprint: None,
            not_before: None,
            not_after: None,
        };
    }

    let meta = extract_signer_cert(&path_wide);
    let (subject, issuer, thumbprint, not_before, not_after) = match meta {
        Some(m) => (m.subject, m.issuer, m.thumbprint, m.not_before, m.not_after),
        None => (None, None, None, None, None),
    };

    SignatureInfo {
        status: trust_status_label(embedded_status),
        status_code: embedded_status,
        signed_by: "embedded",
        catalog_path: None,
        subject,
        issuer,
        thumbprint,
        not_before,
        not_after,
    }
}
