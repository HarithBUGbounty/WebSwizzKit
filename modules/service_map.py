_ALIAS = {"https":"http","ssl/http":"http","microsoft-ds":"smb","netbios-ssn":"smb","ms-wbt-server":"rdp","ms-sql-s":"mssql","domain":"dns"}
_AUX = {"ssh":["auxiliary/scanner/ssh/ssh_version","auxiliary/scanner/ssh/ssh_login"],"ftp":["auxiliary/scanner/ftp/ftp_version","auxiliary/scanner/ftp/ftp_login"],"smb":["auxiliary/scanner/smb/smb_version","auxiliary/scanner/smb/smb_login"],"telnet":["auxiliary/scanner/telnet/telnet_login"],"mysql":["auxiliary/scanner/mysql/mysql_login"],"mssql":["auxiliary/scanner/mssql/mssql_login"],"rdp":["auxiliary/scanner/rdp/rdp_scanner"],"vnc":["auxiliary/scanner/vnc/vnc_login"],"http":["auxiliary/scanner/http/http_version","auxiliary/scanner/http/http_header"],"smtp":["auxiliary/scanner/smtp/smtp_version"],"ldap":["auxiliary/scanner/ldap/ldap_login"],"pop3":["auxiliary/scanner/pop3/pop3_login"],"imap":["auxiliary/scanner/imap/imap_login"]}

def map(services, engine=None):
    out = []
    for s in services or []:
        svc = (s.get("service") or "").lower()
        canon = _ALIAS.get(svc, svc)
        aux = list(_AUX.get(canon, []))
        exploits = []
        text = f"{s.get('product','')} {s.get('version','')}".lower()
        if "samba" in text and any(v in text for v in ("3.","4.0","4.1","4.2","4.3","4.4")): exploits.append("exploit/linux/samba/is_known_pipename")
        if "vsftpd 2.3.4" in text: exploits.append("exploit/unix/ftp/vsftpd_234_backdoor")
        for sid, sout in (s.get("scripts") or {}).items():
            if "VULNERABLE" in (sout or "").upper():
                if "ms17-010" in sid: exploits.append("exploit/windows/smb/ms17_010_eternalblue")
                elif "ms12-020" in sid: exploits.append("exploit/windows/rdp/ms12_020_maxchannelids")
                elif "heartbleed" in sid: exploits.append("exploit/multi/http/openssl_heartbleed")
        out.append({**s, "service": canon or "unknown", "auxiliary": aux, "exploit": list(dict.fromkeys(exploits)), "vuln_hits": []})
    return out
