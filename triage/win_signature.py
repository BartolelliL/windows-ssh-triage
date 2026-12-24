"""Native Windows Authenticode + System Catalog signature verifier via wintrust.dll & crypt32.dll."""

from __future__ import annotations

import ctypes
import os

from .models import SignatureInfo
from .utils import IS_WINDOWS

_SIG_CACHE: dict[tuple[str, int, int], SignatureInfo] = {}

STATUS_MAP = {
    0x00000000: "Valid",
    0x800B0100: "NotSigned",           # TRUST_E_NOSIGNATURE
    0x80096010: "HashMismatch",        # TRUST_E_BAD_DIGEST
    0x800B0101: "Expired",             # CERT_E_EXPIRED
    0x800B0109: "UntrustedRoot",       # CERT_E_UNTRUSTEDROOT
    0x800B010A: "ChainingError",       # CERT_E_CHAINING
    0x800B010C: "Revoked",             # CERT_E_REVOKED
    0x800B0111: "Distrusted",          # TRUST_E_EXPLICIT_DISTRUST
    0x800B0004: "NotTrusted",          # TRUST_E_SUBJECT_NOT_TRUSTED
    0x800B0003: "FormUnknown",         # TRUST_E_SUBJECT_FORM_UNKNOWN
    0x80092026: "SecuritySettings",    # CRYPT_E_SECURITY_SETTINGS
}


def verify_signature(file_path: str) -> SignatureInfo:
    """Verify Authenticode signature (embedded + Windows system catalog) with signer name."""
    if not file_path:
        return SignatureInfo(path="", status="Missing")

    try:
        st = os.stat(file_path)
    except OSError as exc:
        return SignatureInfo(path=file_path, status="Missing", error=str(exc))

    if not os.path.isfile(file_path):
        return SignatureInfo(path=file_path, status="Missing")

    cache_key = (file_path.lower(), st.st_size, st.st_mtime_ns)
    if cache_key in _SIG_CACHE:
        return _SIG_CACHE[cache_key]

    if not IS_WINDOWS:
        info = SignatureInfo(path=file_path, status="UnsupportedOS")
        _SIG_CACHE[cache_key] = info
        return info

    info = _verify_windows_native(file_path)
    _SIG_CACHE[cache_key] = info
    return info


def _verify_windows_native(file_path: str) -> SignatureInfo:
    from ctypes import wintypes

    WTD_UI_NONE = 2
    WTD_REVOKE_NONE = 0
    WTD_CHOICE_FILE = 1
    WTD_CHOICE_CATALOG = 2
    WTD_STATEACTION_VERIFY = 1
    WTD_STATEACTION_CLOSE = 2
    WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    GENERIC_READ = 0x80000000
    FILE_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pcwszFilePath", wintypes.LPCWSTR),
            ("hFile", wintypes.HANDLE),
            ("pgKnownSubject", ctypes.POINTER(GUID)),
        ]

    class WINTRUST_CATALOG_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("dwCatalogVersion", wintypes.DWORD),
            ("pcwszCatalogFilePath", wintypes.LPCWSTR),
            ("pcwszMemberTag", wintypes.LPCWSTR),
            ("pcwszMemberFilePath", wintypes.LPCWSTR),
            ("hMemberFile", wintypes.HANDLE),
            ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)),
            ("cbCalculatedFileHash", wintypes.DWORD),
            ("pcCatalogContext", ctypes.c_void_p),
            ("hCatAdmin", ctypes.c_void_p),
        ]

    class WINTRUST_UNION(ctypes.Union):
        _fields_ = [
            ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
            ("pCatalog", ctypes.POINTER(WINTRUST_CATALOG_INFO)),
        ]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("pPolicyCallbackData", ctypes.c_void_p),
            ("pSIPClientData", ctypes.c_void_p),
            ("dwUIChoice", wintypes.DWORD),
            ("fdwRevocationChecks", wintypes.DWORD),
            ("dwUnionChoice", wintypes.DWORD),
            ("u", WINTRUST_UNION),
            ("dwStateAction", wintypes.DWORD),
            ("hWVTStateData", wintypes.HANDLE),
            ("pwszURLReference", wintypes.LPCWSTR),
            ("dwProvFlags", wintypes.DWORD),
            ("dwUIContext", wintypes.DWORD),
            ("pSignatureSettings", ctypes.c_void_p),
        ]

    class CATALOG_INFO(ctypes.Structure):
        _fields_ = [
            ("cbStruct", wintypes.DWORD),
            ("wszCatalogFile", wintypes.WCHAR * 260),
        ]

    action_guid = GUID(
        0x00AAC56B,
        0xCD44,
        0x11D0,
        (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE),
    )

    wintrust = ctypes.windll.wintrust
    kernel32 = ctypes.windll.kernel32

    wintrust.WinVerifyTrust.argtypes = [
        wintypes.HWND,
        ctypes.POINTER(GUID),
        ctypes.POINTER(WINTRUST_DATA),
    ]
    wintrust.WinVerifyTrust.restype = ctypes.c_long

    # 1) Embedded signature check
    file_info = WINTRUST_FILE_INFO()
    file_info.cbStruct = ctypes.sizeof(WINTRUST_FILE_INFO)
    file_info.pcwszFilePath = file_path
    file_info.hFile = None
    file_info.pgKnownSubject = None

    wtd = WINTRUST_DATA()
    wtd.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    wtd.dwUIChoice = WTD_UI_NONE
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE
    wtd.dwUnionChoice = WTD_CHOICE_FILE
    wtd.u.pFile = ctypes.pointer(file_info)
    wtd.dwStateAction = WTD_STATEACTION_VERIFY
    wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL

    res = wintrust.WinVerifyTrust(
        wintypes.HWND(INVALID_HANDLE_VALUE),
        ctypes.byref(action_guid),
        ctypes.byref(wtd),
    )
    code = res & 0xFFFFFFFF

    # Close state handle to prevent leaks
    wtd.dwStateAction = WTD_STATEACTION_CLOSE
    wintrust.WinVerifyTrust(
        wintypes.HWND(INVALID_HANDLE_VALUE),
        ctypes.byref(action_guid),
        ctypes.byref(wtd),
    )

    if code == 0:
        signer = _extract_signer_subject(file_path)
        return SignatureInfo(
            path=file_path,
            status="Valid",
            status_code=0,
            signature_type="Embedded",
            signer=signer,
        )

    # If explicitly tampered/revoked/distrusted/expired embedded signature, return immediately
    if code not in (0x800B0100, 0x800B0003):
        signer = _extract_signer_subject(file_path)
        return SignatureInfo(
            path=file_path,
            status=STATUS_MAP.get(code, f"Error(0x{code:08X})"),
            status_code=code,
            signature_type="Embedded",
            signer=signer,
        )

    # 2) Windows System Catalog lookup (SHA256 then SHA1 fallback)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    h_file = kernel32.CreateFileW(
        file_path, GENERIC_READ, FILE_SHARE_ALL, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None
    )
    if h_file == INVALID_HANDLE_VALUE or not h_file:
        return SignatureInfo(
            path=file_path,
            status=STATUS_MAP.get(code, f"Error(0x{code:08X})"),
            status_code=code,
            signature_type="None",
            error="Impossibile aprire il file per verifica catalogo",
        )

    try:
        wintrust.CryptCATAdminAcquireContext2.argtypes = [
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        wintrust.CryptCATAdminAcquireContext2.restype = wintypes.BOOL
        wintrust.CryptCATAdminCalcHashFromFileHandle2.argtypes = [
            ctypes.c_void_p,
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_ubyte),
            wintypes.DWORD,
        ]
        wintrust.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL
        wintrust.CryptCATAdminEnumCatalogFromHash.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_ubyte),
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        wintrust.CryptCATAdminEnumCatalogFromHash.restype = ctypes.c_void_p
        wintrust.CryptCATCatalogInfoFromContext.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(CATALOG_INFO),
            wintypes.DWORD,
        ]
        wintrust.CryptCATCatalogInfoFromContext.restype = wintypes.BOOL
        wintrust.CryptCATAdminReleaseCatalogContext.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        wintrust.CryptCATAdminReleaseContext.argtypes = [ctypes.c_void_p, wintypes.DWORD]

        for algo in ("SHA256", "SHA1"):
            h_cat_admin = ctypes.c_void_p()
            if not wintrust.CryptCATAdminAcquireContext2(
                ctypes.byref(h_cat_admin), None, algo, None, 0
            ):
                continue

            try:
                hash_size = wintypes.DWORD(0)
                wintrust.CryptCATAdminCalcHashFromFileHandle2(
                    h_cat_admin, h_file, ctypes.byref(hash_size), None, 0
                )
                if hash_size.value == 0:
                    continue

                hash_buf = (ctypes.c_ubyte * hash_size.value)()
                if not wintrust.CryptCATAdminCalcHashFromFileHandle2(
                    h_cat_admin, h_file, ctypes.byref(hash_size), hash_buf, 0
                ):
                    continue

                h_cat_info = wintrust.CryptCATAdminEnumCatalogFromHash(
                    h_cat_admin, hash_buf, hash_size.value, 0, None
                )
                if not h_cat_info:
                    continue

                try:
                    cat_info = CATALOG_INFO()
                    cat_info.cbStruct = ctypes.sizeof(CATALOG_INFO)
                    if not wintrust.CryptCATCatalogInfoFromContext(
                        h_cat_info, ctypes.byref(cat_info), 0
                    ):
                        continue

                    member_tag = "".join(f"{b:02X}" for b in hash_buf[: hash_size.value])
                    wci = WINTRUST_CATALOG_INFO()
                    wci.cbStruct = ctypes.sizeof(WINTRUST_CATALOG_INFO)
                    wci.dwCatalogVersion = 0
                    wci.pcwszCatalogFilePath = cat_info.wszCatalogFile
                    wci.pcwszMemberTag = member_tag
                    wci.pcwszMemberFilePath = file_path
                    wci.hMemberFile = h_file
                    wci.pbCalculatedFileHash = hash_buf
                    wci.cbCalculatedFileHash = hash_size.value
                    wci.pcCatalogContext = None
                    wci.hCatAdmin = h_cat_admin

                    wtd_cat = WINTRUST_DATA()
                    wtd_cat.cbStruct = ctypes.sizeof(WINTRUST_DATA)
                    wtd_cat.dwUIChoice = WTD_UI_NONE
                    wtd_cat.fdwRevocationChecks = WTD_REVOKE_NONE
                    wtd_cat.dwUnionChoice = WTD_CHOICE_CATALOG
                    wtd_cat.u.pCatalog = ctypes.pointer(wci)
                    wtd_cat.dwStateAction = WTD_STATEACTION_VERIFY
                    wtd_cat.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL

                    cat_res = wintrust.WinVerifyTrust(
                        wintypes.HWND(INVALID_HANDLE_VALUE),
                        ctypes.byref(action_guid),
                        ctypes.byref(wtd_cat),
                    )
                    cat_code = cat_res & 0xFFFFFFFF

                    wtd_cat.dwStateAction = WTD_STATEACTION_CLOSE
                    wintrust.WinVerifyTrust(
                        wintypes.HWND(INVALID_HANDLE_VALUE),
                        ctypes.byref(action_guid),
                        ctypes.byref(wtd_cat),
                    )

                    signer = _extract_signer_subject(cat_info.wszCatalogFile)
                    return SignatureInfo(
                        path=file_path,
                        status=STATUS_MAP.get(cat_code, f"Error(0x{cat_code:08X})"),
                        status_code=cat_code,
                        signature_type="Catalog",
                        signer=signer,
                        catalog_path=cat_info.wszCatalogFile,
                    )
                finally:
                    wintrust.CryptCATAdminReleaseCatalogContext(h_cat_admin, h_cat_info, 0)
            finally:
                wintrust.CryptCATAdminReleaseContext(h_cat_admin, 0)
    except Exception as exc:
        return SignatureInfo(
            path=file_path,
            status=STATUS_MAP.get(code, f"Error(0x{code:08X})"),
            status_code=code,
            signature_type="None",
            error=str(exc),
        )
    finally:
        kernel32.CloseHandle(h_file)

    return SignatureInfo(
        path=file_path,
        status=STATUS_MAP.get(code, f"Error(0x{code:08X})"),
        status_code=code,
        signature_type="None",
    )


def _extract_signer_subject(file_path: str) -> str:
    """Extract simple display name of the Authenticode signer certificate using crypt32.dll."""
    if not IS_WINDOWS or not file_path:
        return ""
    try:
        from ctypes import wintypes

        CERT_QUERY_OBJECT_FILE = 1
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED = 1 << 8
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 1 << 10
        CERT_QUERY_FORMAT_FLAG_BINARY = 1 << 1
        CMSG_SIGNER_INFO_PARAM = 6
        X509_ASN_ENCODING = 0x00000001
        PKCS_7_ASN_ENCODING = 0x00010000
        CERT_FIND_SUBJECT_CERT = 0x000B0000
        CERT_NAME_SIMPLE_DISPLAY_TYPE = 4

        class CRYPT_DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.c_void_p)]

        class CRYPT_BIT_BLOB(ctypes.Structure):
            _fields_ = [
                ("cbData", wintypes.DWORD),
                ("pbData", ctypes.c_void_p),
                ("cUnusedBits", wintypes.DWORD),
            ]

        class CRYPT_ALGORITHM_IDENTIFIER(ctypes.Structure):
            _fields_ = [("pszObjId", ctypes.c_char_p), ("Parameters", CRYPT_DATA_BLOB)]

        class FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

        class CERT_PUBLIC_KEY_INFO(ctypes.Structure):
            _fields_ = [
                ("Algorithm", CRYPT_ALGORITHM_IDENTIFIER),
                ("PublicKey", CRYPT_BIT_BLOB),
            ]

        class CERT_INFO(ctypes.Structure):
            _fields_ = [
                ("dwVersion", wintypes.DWORD),
                ("SerialNumber", CRYPT_DATA_BLOB),
                ("SignatureAlgorithm", CRYPT_ALGORITHM_IDENTIFIER),
                ("Issuer", CRYPT_DATA_BLOB),
                ("NotBefore", FILETIME),
                ("NotAfter", FILETIME),
                ("Subject", CRYPT_DATA_BLOB),
                ("SubjectPublicKeyInfo", CERT_PUBLIC_KEY_INFO),
                ("IssuerUniqueId", CRYPT_BIT_BLOB),
                ("SubjectUniqueId", CRYPT_BIT_BLOB),
                ("cExtension", wintypes.DWORD),
                ("rgExtension", ctypes.c_void_p),
            ]

        class CMSG_SIGNER_INFO_HEAD(ctypes.Structure):
            _fields_ = [
                ("dwVersion", wintypes.DWORD),
                ("Issuer", CRYPT_DATA_BLOB),
                ("SerialNumber", CRYPT_DATA_BLOB),
            ]

        crypt32 = ctypes.windll.crypt32
        crypt32.CryptQueryObject.argtypes = [
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
        ]
        crypt32.CryptQueryObject.restype = wintypes.BOOL
        crypt32.CryptMsgGetParam.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD),
        ]
        crypt32.CryptMsgGetParam.restype = wintypes.BOOL
        crypt32.CertFindCertificateInStore.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        crypt32.CertFindCertificateInStore.restype = ctypes.c_void_p
        crypt32.CertGetNameStringW.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.LPWSTR,
            wintypes.DWORD,
        ]
        crypt32.CertGetNameStringW.restype = wintypes.DWORD
        crypt32.CertFreeCertificateContext.argtypes = [ctypes.c_void_p]
        crypt32.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        crypt32.CryptMsgClose.argtypes = [ctypes.c_void_p]

        h_store = ctypes.c_void_p()
        h_msg = ctypes.c_void_p()
        enc = wintypes.DWORD()
        ctype = wintypes.DWORD()
        ftype = wintypes.DWORD()

        ok = crypt32.CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            ctypes.c_wchar_p(file_path),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            ctypes.byref(enc),
            ctypes.byref(ctype),
            ctypes.byref(ftype),
            ctypes.byref(h_store),
            ctypes.byref(h_msg),
            None,
        )
        if not ok:
            return ""

        try:
            si_size = wintypes.DWORD(0)
            if not crypt32.CryptMsgGetParam(
                h_msg, CMSG_SIGNER_INFO_PARAM, 0, None, ctypes.byref(si_size)
            ):
                return ""

            buf = ctypes.create_string_buffer(si_size.value)
            if not crypt32.CryptMsgGetParam(
                h_msg, CMSG_SIGNER_INFO_PARAM, 0, buf, ctypes.byref(si_size)
            ):
                return ""

            signer_head = CMSG_SIGNER_INFO_HEAD.from_buffer(buf)
            cert_info = CERT_INFO()
            cert_info.Issuer = signer_head.Issuer
            cert_info.SerialNumber = signer_head.SerialNumber

            p_cert = crypt32.CertFindCertificateInStore(
                h_store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SUBJECT_CERT,
                ctypes.byref(cert_info),
                None,
            )
            if not p_cert:
                return ""

            try:
                name_len = crypt32.CertGetNameStringW(
                    p_cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None, 0
                )
                if name_len <= 1:
                    return ""
                name_buf = ctypes.create_unicode_buffer(name_len)
                crypt32.CertGetNameStringW(
                    p_cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, name_buf, name_len
                )
                return name_buf.value
            finally:
                crypt32.CertFreeCertificateContext(p_cert)
        finally:
            if h_store:
                crypt32.CertCloseStore(h_store, 0)
            if h_msg:
                crypt32.CryptMsgClose(h_msg)
    except Exception:
        return ""
