import html
import os
import re
import shlex
import shutil
import platform
import subprocess
import asyncio
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Optional, Callable, Set, Tuple
import httpx

from backend.privileges import raw_network_available
from backend.scanners.archive_utils import cached_probe, safe_extract_zip, stream_download
from backend.scanners.common import EngineStatus, expand_group, parse_targets, run_process

BASE_DIR = Path(__file__).resolve().parent.parent.parent
BIN_DIR = BASE_DIR / "bin"
BIN_DIR.mkdir(parents=True, exist_ok=True)

UNKNOWN_OS = "Indeterminato / Non rilevato"
MAX_GROUP_ADDRESSES = 4096  # a /20: larger networks belong in several scans

_SAFE_TARGET_RE = re.compile(r"^[A-Za-z0-9.\-:/\[\]]+$")
_SAFE_NSE_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def _is_valid_nmap_target(token: str) -> bool:
    if not token or token.startswith("-") or len(token) > 253:
        return False
    return bool(_SAFE_TARGET_RE.match(token))


def is_admin() -> bool:
    """Checks whether the current process has administrator/root privileges."""
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        try:
            return os.geteuid() == 0
        except Exception:
            return False


# Known standard install locations
KNOWN_NMAP_PATHS = [
    r"C:\Program Files (x86)\Nmap\nmap.exe",
    r"C:\Program Files\Nmap\nmap.exe",
    "/usr/bin/nmap",
    "/usr/local/bin/nmap",
]

# Risk and exposure profiles for well-known ports
RISK_PORT_INFO: Dict[int, Dict[str, Any]] = {
    135: {
        "title": "Esposizione MSRPC (Microsoft Remote Procedure Call)",
        "severity": "medium",
        "cvss": 6.5,
        "cwe_id": "CWE-200",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046 - Network Service Discovery",
        "description": "L'endpoint RPC Microsoft (porta 135/TCP) è aperto e raggiungibile. Consente a utenti non autenticati o attaccanti di enumerare interfacce RPC di sistema, endpoint DCOM e informazioni sull'host.",
        "remediation": "Limitare l'accesso alla porta 135 via Windows Defender Firewall ed escludere l'ascolto su interfacce esposte a perimetri non fidati."
    },
    139: {
        "title": "Servizio NetBIOS Session Service Esposto (Porta 139)",
        "severity": "medium",
        "cvss": 5.8,
        "cwe_id": "CWE-200",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046 - Network Service Discovery",
        "description": "Il servizio NetBIOS Session Service (porta 139/TCP) è attivo. Espone nomi di dominio/workgroup, interfacce e può facilitare enumerazione anonima degli utenti.",
        "remediation": "Disabilitare NetBIOS over TCP/IP nelle impostazioni di rete avanzate delle schede di rete e bloccare la porta 139 al perimetro."
    },
    445: {
        "title": "Servizio SMB Microsoft-DS (Porta 445) Esposto",
        "severity": "medium",
        "cvss": 6.5,
        "cwe_id": "CWE-200",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "T1021.002 - SMB/Windows Admin Shares",
        "description": "Il protocollo SMB è attivo sulla porta 445/TCP. Se esposto a segmenti non attendibili o privo di firma obbligatoria, presenta gravi rischi di attacchi NTLM Relay, brute force o exploit di esecuzione remota (es. MS17-010 EternalBlue).",
        "remediation": "Bloccare rigorosamente la porta 445 sul firewall perimetrale, abilitare SMB Signing obbligatorio e disabilitare il protocollo legacy SMBv1."
    },
    3389: {
        "title": "Servizio Microsoft Remote Desktop (RDP) Esposto",
        "severity": "medium",
        "cvss": 6.8,
        "cwe_id": "CWE-200",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078 - Valid Accounts",
        "description": "Porta RDP 3389 aperta sul sistema. Esposizione suscettibile a tentativi continui di brute-force, password spraying e vulnerabilità BlueKeep.",
        "remediation": "Non esporre mai RDP direttamente. Isolarlo dietro una VPN con autenticazione a due fattori (MFA) e abilitare Network Level Authentication (NLA)."
    },
    21: {
        "title": "Servizio FTP (Porta 21) Esposto in Chiaro",
        "severity": "medium",
        "cvss": 6.5,
        "cwe_id": "CWE-319",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078 - Valid Accounts",
        "description": "Il servizio FTP tradizionale trasmette comandi, password e file in chiaro sulla rete senza crittografia.",
        "remediation": "Disabilitare FTP non cifrato e migrare a SFTP (SSH File Transfer Protocol) o FTPS (FTP over TLS/SSL)."
    },
    23: {
        "title": "Protocollo Telnet Esposto Senza Crittografia (Porta 23)",
        "severity": "high",
        "cvss": 8.5,
        "cwe_id": "CWE-319",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078 - Valid Accounts",
        "description": "Il servizio Telnet trasmette credenziali amministrative e comunicazioni interamente in chiaro.",
        "remediation": "Disattivare immediatamente Telnet e utilizzare esclusivamente SSH v2 cifrato."
    },
    3306: {
        "title": "Database MySQL / MariaDB Esposto sulla Rete (Porta 3306)",
        "severity": "medium",
        "cvss": 6.5,
        "cwe_id": "CWE-668",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190 - Exploit Public-Facing Application",
        "description": "Il database MySQL/MariaDB accetta connessioni remote sulla porta 3306. Espone il database ad attacchi di password spraying o exploit.",
        "remediation": "Configurare bind-address = 127.0.0.1 in my.cnf o limitare l'accesso con firewall solo agli application server autorizzati."
    },
    5432: {
        "title": "Database PostgreSQL Esposto sulla Rete (Porta 5432)",
        "severity": "medium",
        "cvss": 6.5,
        "cwe_id": "CWE-668",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190 - Exploit Public-Facing Application",
        "description": "Il server PostgreSQL è raggiungibile sulla porta 5432/TCP.",
        "remediation": "Restringere listen_addresses in postgresql.conf e limitare l'accesso nel file pg_hba.conf ai soli IP fidati."
    },
    6379: {
        "title": "Database In-Memory Redis Esposto (Porta 6379)",
        "severity": "high",
        "cvss": 8.5,
        "cwe_id": "CWE-668",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1552 - Unsecured Credentials",
        "description": "Istanza Redis raggiungibile sulla porta 6379. Se non protetta da password robusta, permette dump immediato della memoria e potenziale RCE.",
        "remediation": "Impostare 'requirepass' robusto in redis.conf ed eseguire il binding unicamente sull'interfaccia di loopback (127.0.0.1)."
    },
    27017: {
        "title": "Database NoSQL MongoDB Esposto (Porta 27017)",
        "severity": "high",
        "cvss": 7.5,
        "cwe_id": "CWE-668",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1552 - Unsecured Credentials",
        "description": "Porta MongoDB 27017 aperta e raggiungibile dall'esterno. Rischio di accesso non autorizzato e data exfiltration.",
        "remediation": "Abilitare security.authorization in mongod.conf e limitare l'accesso solo agli IP autorizzati."
    },
    5985: {
        "title": "Interfaccia Windows Remote Management WinRM HTTP (Porta 5985)",
        "severity": "medium",
        "cvss": 6.5,
        "cwe_id": "CWE-200",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "T1021.006 - Windows Remote Management",
        "description": "Il servizio WinRM HTTP è in ascolto sulla porta 5985/TCP. Consente l'esecuzione remota di comandi PowerShell e WMI su Windows.",
        "remediation": "Disabilitare WinRM HTTP non cifrato sui perimetri non gestiti, forzare l'uso di WinRM HTTPS (porta 5986) con certificati attendibili e limitare l'accesso via firewall."
    },
    554: {
        "title": "Servizio Streaming Video RTSP Esposto (Porta 554 - IP Camera / Media)",
        "severity": "medium",
        "cvss": 5.8,
        "cwe_id": "CWE-319",
        "mitre_tactic": "Collection",
        "mitre_technique": "T1125 - Video Capture",
        "description": "Il protocollo Real Time Streaming Protocol (RTSP, porta 554/TCP) è attivo sull'host (tipico di telecamere IP, NVR o media server). Se non autenticato o configurato con credenziali di default, permette l'intercettazione dei flussi video/audio in chiaro.",
        "remediation": "Impostare credenziali RTSP robuste non predefinite, disabilitare l'accesso anonimo al flusso video e isolare le telecamere IP/dispositivi multimediali su una VLAN IoT dedicata."
    },
    8008: {
        "title": "Interfaccia di Controllo HTTP Alternativa / Smart Cast Esposta (Porta 8008)",
        "severity": "low",
        "cvss": 4.3,
        "cwe_id": "CWE-200",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046 - Network Service Discovery",
        "description": "La porta 8008/TCP (HTTP-Alt / Google Cast / Smart Display API) è aperta sulla LAN. Consente a qualsiasi client sullo stesso segmento di rete di interrogare informazioni sul dispositivo, stato multimediale e configurazione locale senza autenticazione.",
        "remediation": "Isolare i dispositivi Smart Home, Cast e speaker su una VLAN IoT separata dalla rete delle workstation aziendali o personali critiche."
    },
    8009: {
        "title": "Protocollo AJP13 / Cast TLS Control Channel Esposto (Porta 8009)",
        "severity": "low",
        "cvss": 4.3,
        "cwe_id": "CWE-200",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046 - Network Service Discovery",
        "description": "La porta 8009/TCP è attiva (utilizzata da Google Cast control channel su TLS oppure dal connettore Apache JServ Protocol AJP13). Permette il controllo remoto del dispositivo multimediale o la comunicazione diretta con il backend applicativo.",
        "remediation": "Se si tratta di un dispositivo Smart/Cast, segregarlo su VLAN IoT; se si tratta di Apache Tomcat AJP13, disabilitare il connettore o proteggerlo con 'secretRequired=true' (mitigazione Ghostcat CVE-2020-1938)."
    },
    5357: {
        "title": "Servizio Microsoft WSDAPI (Web Services for Devices - Porta 5357) Esposto",
        "severity": "low",
        "cvss": 3.7,
        "cwe_id": "CWE-200",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046 - Network Service Discovery",
        "description": "Il servizio Web Services on Devices (WSDAPI, porta 5357/TCP) è attivo. Viene impiegato da Windows e stampanti di rete per il discovery automatico e la condivisione risorse, esponendo metadati hardware sull'host.",
        "remediation": "Disabilitare l'individuazione della rete (Network Discovery) sui profili firewall non fidati o bloccare la porta 5357/TCP."
    },
    53: {
        "title": "Servizio Risolutore / Server DNS Esposto (Porta 53/TCP)",
        "severity": "low",
        "cvss": 3.5,
        "cwe_id": "CWE-200",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1018 - Remote System Discovery",
        "description": "Il servizio DNS risponde sulla porta 53/TCP (tipico di gateway/router o domain controller). Consente l'enumerazione dei record DNS locali e la risoluzione di nomi host interni.",
        "remediation": "Disabilitare i trasferimenti di zona DNS (AXFR) non autorizzati e limitare le query ricorsive ai soli client della subnet interna."
    }
}


# Curated catalog of essential Purple Team NSE scripts
CURATED_NSE_SCRIPTS = [
    {
        "id": "http-sql-injection",
        "name": "HTTP SQL Injection Detector",
        "categories": ["vuln", "intrusive"],
        "severity": "high",
        "cvss": 8.5,
        "cve": "",
        "description": "Inietta payload SQLi controllati per identificare parametri vulnerabili a SQL Injection.",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190 - Exploit Public-Facing Application"
    },
    {
        "id": "http-stored-xss",
        "name": "HTTP Stored XSS Detector",
        "categories": ["vuln", "intrusive"],
        "severity": "medium",
        "cvss": 6.1,
        "cve": "",
        "description": "Cerca campi input vulnerabili a Stored Cross-Site Scripting (XSS).",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1189 - Drive-by Compromise"
    },
    {
        "id": "http-csrf",
        "name": "HTTP Cross-Site Request Forgery Detector",
        "categories": ["vuln", "safe"],
        "severity": "medium",
        "cvss": 6.5,
        "cve": "",
        "description": "Rileva form HTML privi di token anti-CSRF.",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1189 - Drive-by Compromise"
    },
    {
        "id": "http-security-headers",
        "name": "HTTP Security Headers Audit",
        "categories": ["discovery", "safe"],
        "severity": "low",
        "cvss": 4.3,
        "cve": "",
        "description": "Verifica l'assenza di CSP, HSTS, X-Frame-Options e altri header di protezione.",
        "mitre_tactic": "Reconnaissance",
        "mitre_technique": "T1592 - Gather Victim Host Information"
    },
    {
        "id": "http-enum",
        "name": "HTTP Directory & Application Enumeration",
        "categories": ["discovery", "safe"],
        "severity": "info",
        "cvss": 0.0,
        "cve": "",
        "description": "Enumera file e cartelle comuni, CMS, console di amministrazione e backup web.",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1083 - File and Directory Discovery"
    },
    {
        "id": "http-title",
        "name": "HTTP Title Grabber",
        "categories": ["discovery", "safe"],
        "severity": "info",
        "cvss": 0.0,
        "cve": "",
        "description": "Estrae il tag <title> delle pagine web esposte per categorizzare il servizio.",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046 - Network Service Discovery"
    },
    {
        "id": "http-methods",
        "name": "HTTP Dangerous Methods Check",
        "categories": ["default", "safe"],
        "severity": "medium",
        "cvss": 5.3,
        "cve": "",
        "description": "Identifica metodi HTTP pericolosi abilitati (PUT, DELETE, TRACE).",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190 - Exploit Public-Facing Application"
    },
    {
        "id": "ssl-cert",
        "name": "SSL/TLS Certificate Inspection",
        "categories": ["default", "safe", "discovery"],
        "severity": "low",
        "cvss": 3.7,
        "cve": "",
        "description": "Recupera e valida il certificato X.509 del server (validità, SAN, emittente, scadenza).",
        "mitre_tactic": "Reconnaissance",
        "mitre_technique": "T1592 - Gather Victim Host Information"
    },
    {
        "id": "ssl-enum-ciphers",
        "name": "SSL/TLS Ciphers & Protocol Audit",
        "categories": ["discovery", "safe"],
        "severity": "medium",
        "cvss": 5.9,
        "cve": "",
        "description": "Enumera i protocolli TLS abilitati (TLS 1.0/1.1/1.2/1.3) e le cipher suite deboli (RC4, DES).",
        "mitre_tactic": "Defense Evasion",
        "mitre_technique": "T1573 - Encrypted Channel"
    },
    {
        "id": "ssl-heartbleed",
        "name": "OpenSSL Heartbleed Bug (CVE-2014-0160)",
        "categories": ["vuln", "safe"],
        "severity": "critical",
        "cvss": 7.5,
        "cve": "CVE-2014-0160",
        "description": "Controlla la vulnerabilità Heartbleed che consente il leak della memoria privata TLS.",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1552 - Unsecured Credentials"
    },
    {
        "id": "ssl-poodle",
        "name": "SSLv3 POODLE Vulnerability (CVE-2014-3566)",
        "categories": ["vuln", "safe"],
        "severity": "medium",
        "cvss": 4.3,
        "cve": "CVE-2014-3566",
        "description": "Verifica se il server supporta SSLv3 affetto da attacco POODLE.",
        "mitre_tactic": "Defense Evasion",
        "mitre_technique": "T1573 - Encrypted Channel"
    },
    {
        "id": "smb-vuln-ms17-010",
        "name": "SMB EternalBlue Remote Code Execution (MS17-010)",
        "categories": ["vuln", "safe"],
        "severity": "critical",
        "cvss": 9.8,
        "cve": "CVE-2017-0143",
        "description": "Verifica la vulnerabilità critica EternalBlue utilizzata da WannaCry e NotPetya.",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "T1210 - Exploitation of Remote Services"
    },
    {
        "id": "smb-os-discovery",
        "name": "SMB OS & Domain Discovery",
        "categories": ["default", "safe", "discovery"],
        "severity": "info",
        "cvss": 0.0,
        "cve": "",
        "description": "Raccoglie sistema operativo, nome del dominio, hostname NetBIOS e ora di sistema via SMB.",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1018 - Remote System Discovery"
    },
    {
        "id": "smb-enum-shares",
        "name": "SMB Shares Enumeration",
        "categories": ["discovery", "safe"],
        "severity": "medium",
        "cvss": 5.0,
        "cve": "",
        "description": "Elenca le cartelle condivise Windows accessibili pubblicamente o con credenziali anonime.",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1135 - Network Share Discovery"
    },
    {
        "id": "smb2-security-mode",
        "name": "SMBv2 Security Mode & Signing Audit",
        "categories": ["default", "safe"],
        "severity": "high",
        "cvss": 7.4,
        "cve": "",
        "description": "Rileva se la firma SMB (SMB Signing) è abilitata ma non richiesta (rischio NTLM relay).",
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "T1557.001 - LLMNR/NBT-NS Poisoning and Relay"
    },
    {
        "id": "ssh-auth-methods",
        "name": "SSH Supported Authentication Methods",
        "categories": ["default", "safe"],
        "severity": "low",
        "cvss": 3.0,
        "cve": "",
        "description": "Enumera i metodi di autenticazione consentiti dal demone SSH (password, publickey).",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078 - Valid Accounts"
    },
    {
        "id": "ssh2-enum-algos",
        "name": "SSH2 Key Exchange & Ciphers Audit",
        "categories": ["safe", "discovery"],
        "severity": "low",
        "cvss": 3.7,
        "cve": "",
        "description": "Segnala algoritmi crittografici obsoleti (3DES, arcfour, diffie-hellman-group1-sha1) su SSH.",
        "mitre_tactic": "Defense Evasion",
        "mitre_technique": "T1573 - Encrypted Channel"
    },
    {
        "id": "ftp-anon",
        "name": "Anonymous FTP Login Allowed",
        "categories": ["default", "auth", "safe"],
        "severity": "high",
        "cvss": 7.5,
        "cve": "",
        "description": "Verifica se il server FTP accetta login anonimo ('anonymous' / password vuota).",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078 - Valid Accounts"
    },
    {
        "id": "ftp-vsftpd-backdoor",
        "name": "vsftpd 2.3.4 Smiley Face Backdoor (CVE-2011-2523)",
        "categories": ["vuln", "exploit"],
        "severity": "critical",
        "cvss": 9.8,
        "cve": "CVE-2011-2523",
        "description": "Verifica la presenza della storica backdoor vsftpd 2.3.4 (apre shell su porta 6200).",
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059 - Command and Scripting Interpreter"
    },
    {
        "id": "dns-zone-transfer",
        "name": "DNS Zone Transfer (AXFR)",
        "categories": ["discovery", "safe"],
        "severity": "high",
        "cvss": 7.5,
        "cve": "",
        "description": "Tenta il trasferimento di zona completo (AXFR) su server DNS non configurati correttamente.",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1590.002 - DNS"
    },
    {
        "id": "dns-recursion",
        "name": "DNS Open Recursion Resolver Check",
        "categories": ["default", "safe"],
        "severity": "medium",
        "cvss": 5.3,
        "cve": "",
        "description": "Identifica resolver DNS aperti utilizzabili per attacchi di amplificazione DDoS.",
        "mitre_tactic": "Impact",
        "mitre_technique": "T1498 - Network Denial of Service"
    },
    {
        "id": "rdp-enum-encryption",
        "name": "RDP Encryption & NLA Audit",
        "categories": ["safe", "discovery"],
        "severity": "medium",
        "cvss": 5.0,
        "cve": "",
        "description": "Verifica se RDP richiede Network Level Authentication (NLA) o usa cifratura debole.",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078 - Valid Accounts"
    },
    {
        "id": "rdp-vuln-ms12-020",
        "name": "MS12-020 RDP Denial of Service / RCE",
        "categories": ["vuln", "safe"],
        "severity": "high",
        "cvss": 8.5,
        "cve": "CVE-2012-0002",
        "description": "Rileva sistemi RDP vulnerabili a pacchetti malformati MS12-020.",
        "mitre_tactic": "Impact",
        "mitre_technique": "T1499 - Endpoint Denial of Service"
    },
    {
        "id": "mysql-empty-password",
        "name": "MySQL Root Empty Password Check",
        "categories": ["auth", "safe"],
        "severity": "critical",
        "cvss": 9.8,
        "cve": "",
        "description": "Controlla se l'account root o anonimo di MySQL è accessibile senza password.",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078 - Valid Accounts"
    },
    {
        "id": "redis-info",
        "name": "Redis Information & Exposure Audit",
        "categories": ["discovery", "safe"],
        "severity": "high",
        "cvss": 8.0,
        "cve": "",
        "description": "Interroga Redis per estrarre statistiche INFO e verificare l'assenza di autenticazione.",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046 - Network Service Discovery"
    },
    {
        "id": "mongodb-info",
        "name": "MongoDB Unauthenticated Info Dump",
        "categories": ["discovery", "safe"],
        "severity": "high",
        "cvss": 8.0,
        "cve": "",
        "description": "Rileva istanze MongoDB esposte senza autenticazione ed elenca i database.",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1552 - Unsecured Credentials"
    },
    {
        "id": "snmp-info",
        "name": "SNMP Information & Community String Grabber",
        "categories": ["default", "discovery", "safe"],
        "severity": "medium",
        "cvss": 5.0,
        "cve": "",
        "description": "Estrae informazioni hardware, interfacce e routing usando community string pubbliche (public).",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1018 - Remote System Discovery"
    },
    {
        "id": "vulners",
        "name": "Vulners CVE Lookup Engine",
        "categories": ["vuln", "safe"],
        "severity": "high",
        "cvss": 7.5,
        "cve": "",
        "description": "Correlazione automatica delle versioni dei software rilevati con il database Vulners CVE.",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046 - Network Service Discovery"
    },
    {
        "id": "banner",
        "name": "Service Banner Grabber",
        "categories": ["discovery", "safe"],
        "severity": "info",
        "cvss": 0.0,
        "cve": "",
        "description": "Cattura l'header o il banner inviato dal servizio subito dopo la connessione TCP.",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046 - Network Service Discovery"
    }
]

ZENMAP_PRESETS = [
    {
        "id": "quick_discovery",
        "name": "Quick Port & Host Discovery",
        "description": "Scansione rapida TCP top-100 porte e rilevamento base servizi.",
        "flags": ["-sT", "-F", "--version-light", "-T4"],
        "recommended_for": "Inventario immediato e perimetri ampi."
    },
    {
        "id": "full_purple",
        "name": "Full Purple Team Assessment",
        "description": "Scansione TCP completa, service banner grabbing, OS detection e script standard.",
        "flags": ["-sT", "-sV", "-sC", "--version-all", "-O", "-T4"],
        "recommended_for": "Audit approfondito perimetrale o interno."
    },
    {
        "id": "nse_vuln_sweep",
        "name": "NSE Vulnerability & CVE Sweep",
        "description": "Esegue tutti gli script NSE della categoria 'vuln' per rilevare exploit noti.",
        "flags": ["-sT", "-sV", "--script", "vuln", "-T3"],
        "recommended_for": "Verifica CVE perimetrali ed exploit critici."
    },
    {
        "id": "web_ssl_audit",
        "name": "Web & TLS/SSL Audit",
        "description": "Targettizzato sulle porte HTTP/HTTPS (80, 443, 8080, 8443) con script SSL e Web.",
        "flags": ["-sT", "-p", "80,443,8000,8080,8443,9000", "--script", "http-security-headers,http-methods,ssl-cert,ssl-enum-ciphers,ssl-heartbleed"],
        "recommended_for": "Applicazioni web ed API gateway."
    },
    {
        "id": "smb_infra_audit",
        "name": "Internal Infrastructure & Active Directory SMB",
        "description": "Ispezione porte Active Directory, SMB, RDP (135, 139, 445, 3389) con script di audit sicurezza.",
        "flags": ["-sT", "-p", "135,139,445,3389", "--script", "smb-os-discovery,smb2-security-mode,smb-enum-shares,smb-vuln-ms17-010,rdp-enum-encryption"],
        "recommended_for": "Segmenti LAN aziendali e controller di dominio."
    },
    {
        "id": "stealth_syn",
        "name": "Stealth Low & Slow Scan",
        "description": "Scansione a bassa intensità per ridurre il rumore su IDS/SIEM.",
        "flags": ["-sT", "-T2", "--randomize-hosts"],
        "recommended_for": "Scansioni silenziose o test di rilevamento SOC."
    }
]


def detect_nmap() -> Dict[str, Any]:
    target_exe = "nmap.exe" if platform.system() == "Windows" else "nmap"
    nmap_path: Optional[str] = None

    # 1. Check portable workspace installation in bin/nmap first or fallback after PATH
    sys_nmap = shutil.which("nmap")
    if sys_nmap and Path(sys_nmap).is_file():
        nmap_path = sys_nmap

    if not nmap_path:
        for cand in sorted(BIN_DIR.glob(f"nmap/**/{target_exe}"), reverse=True):
            if cand.is_file():
                nmap_path = str(cand)
                break

    if not nmap_path:
        for p in KNOWN_NMAP_PATHS:
            if os.path.isfile(p):
                nmap_path = p
                break

    if not nmap_path:
        return {
            "installed": False,
            "version": "",
            "path": "",
            "scripts_dir": "",
            "nse_count": 0
        }

    def _ask_version() -> str:
        try:
            proc = subprocess.run([nmap_path, "--version"], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            return ""
        m = re.search(r"Nmap version ([0-9\.]+)", proc.stdout)
        return m.group(1) if m else (proc.stdout.splitlines()[0] if proc.stdout else "")

    version = cached_probe("nmap", nmap_path, _ask_version) or "Unknown"

    # Locate scripts folder
    scripts_dir = ""
    nse_count = 0
    parent_dir = Path(nmap_path).parent
    possible_scripts = [
        parent_dir / "scripts",
        parent_dir / "share" / "nmap" / "scripts",
        Path("/usr/share/nmap/scripts"),
    ]
    for sdir in possible_scripts:
        if sdir.is_dir():
            scripts_dir = str(sdir)
            try:
                nse_files = list(sdir.glob("*.nse"))
                nse_count = len(nse_files)
            except Exception:
                pass
            break

    return {
        "installed": True,
        "version": version,
        "path": nmap_path,
        "scripts_dir": scripts_dir,
        "nse_count": nse_count
    }


def get_nse_catalog(category: Optional[str] = None, search: Optional[str] = None) -> Dict[str, Any]:
    detection = detect_nmap()
    items = list(CURATED_NSE_SCRIPTS)

    # If scripts_dir exists, enrich with filenames not in curated
    if detection["installed"] and detection["scripts_dir"]:
        curated_ids = {item["id"] for item in items}
        try:
            index = _nse_script_index(detection["scripts_dir"])
            if index:
                # Offering a script this Nmap does not have would only produce a scan without it
                items = [i for i in items if i["id"] in index]
            for script_id, categories in sorted(index.items()):
                if script_id not in curated_ids:
                    items.append({
                        "id": script_id,
                        "name": script_id.replace("-", " ").title(),
                        "categories": categories,
                        "severity": "info",
                        "cvss": 0.0,
                        "cve": "",
                        "description": f"Script NSE ufficiale Nmap ({script_id}.nse) disponibile sul disco.",
                        "mitre_tactic": "Discovery",
                        "mitre_technique": "T1046 - Network Service Discovery"
                    })
        except Exception:
            pass

    # Filtering
    if category and category != "all":
        items = [i for i in items if category.lower() in [c.lower() for c in i.get("categories", [])]]

    if search:
        q = search.lower()
        items = [
            i for i in items
            if q in i["id"].lower() or q in i["name"].lower() or q in i.get("description", "").lower()
        ]

    return {
        "total": len(items),
        "scripts": items,
        "presets": ZENMAP_PRESETS,
        "nmap_info": detection
    }


_NSE_CATEGORIES = {
    "auth", "broadcast", "brute", "default", "discovery", "dos", "exploit", "external",
    "fuzzer", "intrusive", "malware", "safe", "version", "vuln",
}
# Never run unless named by an operator who knows: they can take a service down or guess passwords
_NSE_BLOCKED_CATEGORIES = {"dos", "brute", "fuzzer"}
_NSE_CATEGORY_EXPR = {
    "vuln": "vuln and not (dos or brute or fuzzer)",
    # broadcast scripts talk to the scanner's own LAN, external ones hand the target to third parties
    "safe": "safe and not (broadcast or external)",
    "discovery": "discovery and not (broadcast or external or dos or brute)",
    "default": "default",
    "exploit": "exploit and not (dos or brute or fuzzer)",
    "intrusive": "intrusive and not (dos or brute or fuzzer or exploit)",
    "auth": "auth and not brute",
}
_SLOW_NSE = {"vuln", "safe", "discovery", "intrusive", "exploit"}


def _nse_script_index(scripts_dir: str) -> Dict[str, List[str]]:
    """{script id: categories} of the scripts really installed ({} when the folder is unknown)."""
    if not scripts_dir:
        return {}
    root = Path(scripts_dir)
    index = {f.stem: ["discovery"] for f in root.glob("*.nse")}
    try:
        db_text = (root / "script.db").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return index
    for name, cats in re.findall(r'filename\s*=\s*"([^"]+)\.nse",\s*categories\s*=\s*\{([^}]*)\}', db_text):
        if name in index:
            index[name] = re.findall(r'"([^"]+)"', cats) or index[name]
    return index


def _select_nse(requested: Optional[List[str]], scripts_dir: str) -> Tuple[str, List[str]]:
    """Build the --script argument. One unknown name makes Nmap quit without scanning, so they are removed here."""
    index = _nse_script_index(scripts_dir)
    chosen: List[str] = []
    dropped: List[str] = []
    for raw in requested or []:
        name = str(raw).strip()
        if name.endswith(".nse"):
            name = name[:-4]
        if not name or not _SAFE_NSE_RE.match(name):
            dropped.append(f"{raw} (nome non valido)")
        elif name in _NSE_BLOCKED_CATEGORIES or name in ("broadcast", "external", "malware", "version", "all"):
            dropped.append(f"{name} (categoria non consentita)")
        elif name in _NSE_CATEGORIES:
            chosen.append(_NSE_CATEGORY_EXPR.get(name, name))
        elif index and name not in index:
            dropped.append(f"{name} (non presente in questa installazione di Nmap)")
        elif _NSE_BLOCKED_CATEGORIES & set(index.get(name, [])):
            dropped.append(f"{name} (script DoS/brute force/fuzzing)")
        else:
            chosen.append(name)
    return ",".join(dict.fromkeys(chosen)), dropped


def parse_ports(spec: Any) -> List[int]:
    """"22,80,8000-8010" (or a list) -> sorted unique ports. Raises ValueError. Named presets are not handled here."""
    items = spec if isinstance(spec, (list, tuple, set)) else re.split(r"[\s,;]+", str(spec or ""))
    ports: Set[int] = set()
    for item in items:
        text = str(item).strip()
        if not text:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", text)
        if not m:
            raise ValueError(f"Porta non valida: {text!r}")
        first, last = int(m.group(1)), int(m.group(2) or m.group(1))
        if not 1 <= first <= last <= 65535:
            raise ValueError(f"Intervallo di porte non valido: {text!r}")
        ports.update(range(first, last + 1))
    return sorted(ports)


def _format_ports(ports: List[int]) -> str:
    groups: List[List[int]] = []
    for p in ports:
        if groups and p == groups[-1][1] + 1:
            groups[-1][1] = p
        else:
            groups.append([p, p])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in groups)


def _port_plan(ports: Any) -> Tuple[List[str], int]:
    """(nmap arguments, number of ports) for the configured selection."""
    name = str(ports or "top-1000").strip().lower() if not isinstance(ports, (list, tuple, set)) else ""
    if name == "top-100":
        return ["-F"], 100
    if name in ("top-1000", "default"):
        return [], 1000
    if name in ("all", "full", "1-65535", "0-65535"):
        return ["-p", "1-65535"], 65535
    wanted = parse_ports(ports)
    if not wanted:
        return [], 1000
    return ["-p", _format_ports(wanted)], len(wanted)


_PLAIN_FLAGS = {
    "-sV", "-sC", "-F", "-v", "-vv", "-n", "--open", "--version-light", "--version-all",
    "--randomize-hosts", "--traceroute", "--reason",
    "-T0", "-T1", "-T2", "-T3", "-T4", "-T5",
}
# Options with a value that the structured fields (ports, scripts, output) already cover
_VALUE_FLAGS_ELSEWHERE = {"-p", "--top-ports", "--script", "-oX", "-oN", "-oG", "-oA", "-iL"}


def _parse_flags(nmap_flags: Any, admin: bool) -> Tuple[List[str], List[str], Dict[str, str]]:
    """(accepted flags, dropped flags, values of -p/--top-ports/--script found in the string)."""
    raw_tokens: List[str] = []
    for item in ([nmap_flags] if isinstance(nmap_flags, str) else list(nmap_flags or [])):
        try:
            raw_tokens.extend(shlex.split(str(item)))
        except ValueError:
            raw_tokens.extend(str(item).split())
    if not raw_tokens:
        raw_tokens = ["-sT", "-sV", "-T4"]

    flags: List[str] = []
    dropped: List[str] = []
    embedded: Dict[str, str] = {}
    scan_type = "-sT"
    i = 0
    while i < len(raw_tokens):
        tok = raw_tokens[i].strip()
        i += 1
        if not tok.startswith("-") or tok == "-":
            continue  # "nmap" itself, or targets repeated in the command preview
        name, eq, value = tok.partition("=")
        if name in _VALUE_FLAGS_ELSEWHERE:
            if not eq and i < len(raw_tokens):
                value = raw_tokens[i]
                i += 1
            embedded[name] = value
        elif re.fullmatch(r"-p[\d,-]+", tok):
            embedded["-p"] = tok[2:]
        elif tok in ("-sS", "-sT"):
            scan_type = tok if admin else "-sT"
        elif tok == "-A":
            flags += ["-sV", "-sC"] + (["-O"] if admin else [])
        elif tok in ("-O", "-sU"):
            if admin:
                flags.append(tok)
            else:
                dropped.append(f"{tok} (richiede privilegi Administrator/root)")
        elif tok in ("-Pn", "-P0", "-PN"):
            pass  # always added
        elif tok in _PLAIN_FLAGS:
            flags.append(tok)
        else:
            dropped.append(tok)
    flags = [f for f in dict.fromkeys(flags) if f != "-F"]  # the port selection decides
    return [scan_type] + flags, dropped, embedded


async def run_nmap_scan(
    targets: str,
    ports: Optional[Any] = None,
    nmap_flags: Optional[Any] = None,
    nse_scripts: Optional[List[str]] = None,
    log_callback: Optional[Callable[[str, str], Any]] = None,
    onion_mode: bool = False,
    proxy_url: Optional[str] = None,
    should_stop: Optional[Callable[[], bool]] = None,
    status: Optional[EngineStatus] = None,
) -> Dict[str, Any]:
    status = status if status is not None else EngineStatus()

    def log(level: str, msg: str):
        if log_callback:
            try:
                log_callback(level, msg)
            except Exception:
                pass

    detection = detect_nmap()
    if not detection["installed"]:
        raise RuntimeError("Nmap non è installato sul sistema o non è raggiungibile.")

    nmap_bin = detection["path"]
    if onion_mode or proxy_url:
        # Nmap opens raw/UDP sockets and resolves names by itself: no wrapper makes that leak-proof.
        log("INFO", "[Nmap Engine] Saltato in modalità Onion/Proxy per prevenire DNS/IP leak: port scan eseguito via tunnel SOCKS5 Native Net.")
        status.degrade("skipped", "Nmap non può passare da un proxy senza esporre l'IP reale")
        return {"hosts": [], "findings": [], "skipped_for_proxy": True, "status": status}

    # Not root, but allowed to give Nmap the raw sockets it needs: Nmap has to be told, or it only looks at the user id
    raw_network = not is_admin() and raw_network_available()
    nmap_cmd = [nmap_bin, "--privileged"] if raw_network else [nmap_bin]
    clean_flags, dropped_flags, embedded = _parse_flags(nmap_flags, is_admin() or raw_network)
    if dropped_flags:
        log("WARN", f"[Nmap Engine] Opzioni non applicate: {', '.join(dropped_flags)}")

    if not ports:
        ports = embedded.get("-p") or {"100": "top-100", "1000": "top-1000"}.get(embedded.get("--top-ports", "")) or "top-1000"
    port_args, port_count = _port_plan(ports)

    if not nse_scripts and embedded.get("--script"):
        nse_scripts = embedded["--script"].split(",")
    script_arg, dropped_nse = _select_nse(nse_scripts, detection.get("scripts_dir", ""))
    if dropped_nse:
        log("WARN", f"[Nmap Engine] Script NSE esclusi: {', '.join(dropped_nse)}")
        if not script_arg:
            status.degrade("partial", "nessuno degli script NSE richiesti è eseguibile")

    parsed, rejected = parse_targets(targets)
    for entry in rejected:
        log("WARN", f"[Nmap Engine] Target rifiutato dai controlli di sicurezza: {entry}")
        status.degrade("partial", f"target non valido: {entry[:80]}")
    if not parsed:
        raise ValueError("Nessun target valido specificato per la scansione Nmap.")

    explicit = list(dict.fromkeys(t.host for t in parsed if not t.is_group))
    extra_ports: Dict[str, Set[int]] = {}
    for t in parsed:
        if t.port:
            extra_ports.setdefault(t.host, set()).add(t.port)

    # Networks and ranges: look for live hosts first, so that dead addresses do not eat the time budget
    discovered_hosts_meta: Dict[str, Dict[str, Any]] = {}
    group_addresses: List[str] = []
    for t in (t for t in parsed if t.is_group):
        addresses, omitted = await asyncio.to_thread(expand_group, t, MAX_GROUP_ADDRESSES)
        if omitted:
            log("WARN", f"[Nmap Engine] {t.raw}: analizzati i primi {len(addresses)} indirizzi, {omitted} esclusi. Dividi la rete in più scansioni.")
            status.degrade("partial", f"{t.raw}: {omitted} indirizzi non analizzati")
        group_addresses.extend(addresses)
    group_addresses = [a for a in dict.fromkeys(group_addresses) if a not in explicit]

    unconfirmed: Set[str] = set()
    if group_addresses:
        log("INFO", f"[Nmap Subnet Discovery] Ricerca host attivi su {len(group_addresses)} indirizzi...")
        for family in (4, 6):
            batch = [a for a in group_addresses if (":" in a) == (family == 6)]
            if not batch:
                continue
            args = nmap_cmd + (["-6"] if family == 6 else []) + ["-sn", "-oX", "-", "-iL", "-"]
            res = await run_process(
                args, timeout=120 + len(batch) * 0.5, should_stop=should_stop, input_data="\n".join(batch).encode("ascii"),
                raw_network=raw_network,
            )
            for sh in parse_nmap_xml(res.text, None)[0]:
                discovered_hosts_meta[sh["ip"]] = sh
            if res.timed_out or (res.returncode not in (0, None) and not res.stopped):
                status.degrade("partial", "ricerca degli host attivi non completata")
        live_ips = list(discovered_hosts_meta)
        if live_ips:
            log("INFO", f"[Nmap Subnet Discovery] Rilevati {len(live_ips)} host attivi: {', '.join(live_ips[:64])}")
        elif len(group_addresses) <= 256:
            log("WARN", "[Nmap Subnet Discovery] Nessun host ha risposto al ping discovery; proseguo su tutti gli indirizzi.")
            live_ips = group_addresses
            unconfirmed = set(group_addresses)
        else:
            log("WARN", "[Nmap Subnet Discovery] Nessun host ha risposto al discovery.")
            status.degrade("partial", f"nessun host attivo rilevato su {len(group_addresses)} indirizzi")
        scan_hosts = explicit + live_ips
    else:
        scan_hosts = explicit

    if should_stop and should_stop():
        return {"hosts": [], "findings": [], "status": status}

    # Time budget: proportional to the work, with Nmap giving up on single slow hosts before we give up on Nmap
    timing = next((f for f in clean_flags if f.startswith("-T")), "-T4")
    slow = {"-T0": 60, "-T1": 20, "-T2": 5}.get(timing, 1)
    per_host = 120 if port_count <= 100 else (300 if port_count <= 1000 else 300 + port_count // 50)
    if "-sU" in clean_flags:
        per_host += 900
    if script_arg or "-sC" in clean_flags:
        per_host += 600 if _SLOW_NSE & {str(s).strip() for s in nse_scripts or []} else 180
    per_host = min(per_host * slow, 3 * 3600)
    if slow == 1 and port_count > 1000 and "-sU" not in clean_flags:
        clean_flags += ["--min-rate", "500"]
    if len(scan_hosts) > 5 and "-sV" in clean_flags and "--version-all" not in clean_flags:
        clean_flags.append("--version-light")
    clean_flags += ["-Pn", "--max-retries", "2", "--host-timeout", f"{int(per_host)}s"]

    jobs: List[Tuple[List[str], List[str]]] = []
    for family in (4, 6):
        batch = [h for h in scan_hosts if (":" in h) == (family == 6)]
        if batch:
            jobs.append(((["-6"] if family == 6 else []) + port_args, batch))
    # host:port written by the user: always checked, even outside the chosen port selection
    covered = set(parse_ports(port_args[1])) if port_args[:1] == ["-p"] else set()
    for host, wanted in extra_ports.items():
        missing = sorted(wanted - covered)
        if missing:
            jobs.append(((["-6"] if ":" in host else []) + ["-p", _format_ports(missing)], [host]))

    hosts: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    raw_xml: List[str] = []
    commands: List[str] = []
    for extra, batch in jobs:
        args = nmap_cmd + ["-oX", "-"] + clean_flags + extra
        if script_arg:
            args += ["--script", script_arg]
        args += ["-iL", "-"]
        cmd_str = " ".join(args)
        commands.append(cmd_str)
        log("INFO", f"Avvio esecuzione Nmap su {len(batch)} host: {cmd_str}")
        total = min(per_host * (1 + (len(batch) - 1) // 16) + 120, 4 * 3600)
        res = await run_process(
            args, timeout=total, should_stop=should_stop, input_data="\n".join(batch).encode("ascii"), raw_network=raw_network,
        )
        raw_xml.append(res.text)
        job_hosts, job_findings = parse_nmap_xml(res.text, log_callback)
        _merge_hosts(hosts, job_hosts)
        findings.extend(job_findings)

        error = _nmap_error(res.text) or (res.error_tail(300) if res.returncode not in (0, None) else "")
        if res.stopped:
            status.degrade("partial", "interrotto dall'utente")
            break
        if res.timed_out:
            log("ERROR", f"Timeout globale Nmap raggiunto ({int(total)}s): conservati i risultati degli host già completati.")
            status.degrade("partial" if job_hosts else "failed", f"timeout dopo {int(total)}s")
        elif error or res.returncode != 0:
            log("ERROR", f"Nmap terminato con errore: {error or f'codice {res.returncode}'}")
            status.degrade("partial" if job_hosts else "failed", error or f"codice di uscita {res.returncode}")
        for name in re.findall(r'Failed to resolve "?([^"\s]+?)"?\.?(?:\s|$)', res.stderr.decode("utf-8", "replace")):
            log("WARN", f"[Nmap Engine] Impossibile risolvere {name}")
            status.degrade("partial" if job_hosts else "failed", f"nome non risolto: {name[:80]}")

    timed_out_hosts = [h["ip"] for h in hosts if h.get("incomplete")]
    if timed_out_hosts:
        log("WARN", f"[Nmap Engine] Tempo massimo per host superato, porte NON verificate: {', '.join(timed_out_hosts[:20])}")
        status.degrade("partial", f"{len(timed_out_hosts)} host non completati per timeout")

    # Discovery data (name, MAC) completes the port scan; addresses nobody answered from are not assets
    by_ip = {h["ip"]: h for h in hosts}
    for dip, dmeta in discovered_hosts_meta.items():
        h_obj = by_ip.get(dip)
        if h_obj is None:
            hosts.append({**dmeta, "ports": [], "alive": True, "incomplete": True})
            continue
        h_obj["alive"] = True
        if dmeta.get("hostname") not in (None, "", dip) and h_obj.get("hostname") in (None, "", dip):
            h_obj["hostname"] = dmeta["hostname"]
        for key in ("mac", "vendor"):
            h_obj[key] = h_obj.get(key) or dmeta.get(key, "")
        if h_obj.get("os") in (None, "", UNKNOWN_OS):
            h_obj["os"] = dmeta.get("os") or UNKNOWN_OS
    hosts = [h for h in hosts if h.get("alive") or h["ip"] not in unconfirmed]

    for h in hosts:
        if h.get("ports") or h.get("incomplete") or not h.get("alive"):
            continue
        hip, hname = h["ip"], h.get("hostname") or h["ip"]
        hos = h.get("os") or "Host Attivo"
        findings.append({
            "host": hip,
            "port": 0,
            "protocol": "arp/icmp",
            "service": "host-discovery",
            "title": f"Asset di Rete Attivo Rilevato: {hname}",
            "severity": "info",
            "cvss": 0.0,
            "cve_ids": "",
            "cwe_id": "",
            "source_engine": "nmap",
            "description": f"Il dispositivo {hip} ({hname}) è attivo. Nessuna porta aperta tra le {port_count} verificate.",
            "evidence": f"IP: {hip}\nHostname: {hname}\nFingerprint Hardware/OS: {hos}\nPorte verificate: {port_count}, aperte: 0",
            "remediation": "Verificare che il dispositivo sia censito nell'inventario degli asset autorizzati (CMDB) e che risieda nella VLAN corretta (es. separazione VLAN IoT/Guest).",
            "mitre_tactic": "Discovery",
            "mitre_technique": "T1018 - Remote System Discovery",
            "ai_insight": f"Dispositivo attivo identificato sulla rete ({hos}).",
        })

    status.findings += len(findings)
    log("INFO" if status.status == "ok" else "WARN", f"Nmap terminato (esito: {status.status}). Host rilevati: {len(hosts)}, Finding estratti: {len(findings)}")
    return {
        "hosts": hosts,
        "findings": findings,
        "raw_xml": "\n".join(raw_xml),
        "command": " && ".join(commands),
        "status": status,
    }


def _merge_hosts(into: List[Dict[str, Any]], new: List[Dict[str, Any]]) -> None:
    known = {h["ip"]: h for h in into}
    for h in new:
        cur = known.get(h["ip"])
        if cur is None:
            into.append(h)
            known[h["ip"]] = h
            continue
        have = {(p["port"], p["protocol"]) for p in cur["ports"]}
        cur["ports"] = sorted(cur["ports"] + [p for p in h["ports"] if (p["port"], p["protocol"]) not in have], key=lambda p: p["port"])
        cur["alive"] = cur.get("alive") or h.get("alive")
        cur["incomplete"] = cur.get("incomplete") or h.get("incomplete")


def _nmap_error(xml_data: str) -> str:
    """Message Nmap leaves in its XML when it quits (exit="error")."""
    m = re.search(r'<finished[^>]*\bexit="error"[^>]*\berrormsg="([^"]*)"', xml_data[-20_000:])
    if not m:
        return ""
    return re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()[:300] or "errore non specificato"


def _iter_xml_hosts(xml_data: str) -> List[ET.Element]:
    """Complete <host> elements, including those written before Nmap was interrupted."""
    parser = ET.XMLPullParser(events=("end",))
    found: List[ET.Element] = []

    def collect() -> None:
        for _event, el in parser.read_events():
            if el.tag == "host":
                found.append(el)

    try:
        for start in range(0, len(xml_data), 65536):
            parser.feed(xml_data[start:start + 65536])
            collect()
    except ET.ParseError:
        try:
            collect()
        except ET.ParseError:
            pass
    return found


def open_port_finding(host: str, port: int, proto: str, service: str, detail: str, engine: str) -> Dict[str, Any]:
    """Finding for an open port: same wording from every engine, so that they merge."""
    meta = RISK_PORT_INFO.get(port) if proto == "tcp" else None
    common = {
        "host": host, "port": port, "protocol": proto, "service": service, "cve_ids": "",
        "source_engine": engine, "signature": f"port:{port}/{proto}",
        "evidence": f"Porta {port}/{proto} aperta.\nServizio: {service}\nProdotto/Banner: {detail or 'Non identificato'}",
    }
    if meta:
        return {**common, **{k: meta[k] for k in (
            "title", "severity", "cvss", "cwe_id", "description", "remediation", "mitre_tactic", "mitre_technique")},
            "ai_insight": f"{service} esposto su porta {port}."}
    return {
        **common,
        "title": f"Superficie d'Attacco: Servizio Attivo sulla Porta {port}/{proto.upper()}",
        "severity": "info",
        "cvss": 0.0,
        "cwe_id": "",
        "description": f"Il servizio '{service}' è in ascolto e accessibile sulla porta {port}/{proto}. Valutare se l'esposizione è necessaria, secondo il principio di minima superficie di attacco.",
        "remediation": f"Verificare che l'esposizione della porta {port} sia strettamente richiesta e limitarla con regole firewall ai soli IP autorizzati.",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046 - Network Service Discovery",
        "ai_insight": f"Servizio attivo ({service}).",
    }


def parse_nmap_xml(xml_data: str, log_callback: Optional[Callable[[str, str], Any]] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    hosts: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    if not xml_data.strip():
        return hosts, findings

    for host_el in _iter_xml_hosts(xml_data):
        status_el = host_el.find("status")
        if status_el is None or status_el.get("state") != "up":
            continue

        # IP addresses, MAC & hostnames
        ip_addr = ""
        mac_addr = ""
        mac_vendor = ""
        for addr in host_el.findall("address"):
            atype = addr.get("addrtype")
            if atype in ["ipv4", "ipv6"] and not ip_addr:
                ip_addr = addr.get("addr", "")
            elif atype == "mac":
                mac_addr = addr.get("addr", "")
                mac_vendor = addr.get("vendor", "")
        if not ip_addr:
            continue

        # The name the user asked for wins over the PTR record
        names = host_el.findall("hostnames/hostname")
        named = next((n for n in names if n.get("type") == "user"), names[0] if names else None)
        hostname = named.get("name", "") if named is not None else ""

        # OS detection
        os_name = UNKNOWN_OS
        osmatch = host_el.find("os/osmatch")
        if osmatch is not None:
            os_name = osmatch.get("name", os_name)
        if os_name == UNKNOWN_OS and (mac_vendor or mac_addr):
            os_name = f"{mac_vendor} (MAC: {mac_addr})" if mac_vendor and mac_addr else (mac_vendor or f"MAC: {mac_addr}")

        host_dict: Dict[str, Any] = {
            "ip": ip_addr,
            "hostname": hostname or ip_addr,
            "os": os_name,
            "mac": mac_addr,
            "vendor": mac_vendor,
            "ports": [],
        }
        # With -Pn every address is "up" (reason user-set): only an answer proves that something is there
        alive = status_el.get("reason") not in ("user-set", None) or any(
            e.get("state") == "closed" for e in host_el.findall("ports/extraports")
        )
        if host_el.get("timedout") == "true":
            host_dict["incomplete"] = True

        for port_el in host_el.findall("ports/port"):
            pst_el = port_el.find("state")
            pstate = pst_el.get("state") if pst_el is not None else "closed"
            if pstate in ("open", "closed"):
                alive = True
            if pstate != "open":
                continue
            port_id = int(port_el.get("portid", 0))
            proto = port_el.get("protocol", "tcp")

            svc_el = port_el.find("service")
            svc = svc_el.attrib if svc_el is not None else {}
            svc_name = svc.get("name", "unknown")
            product, version, extrainfo = svc.get("product", ""), svc.get("version", ""), svc.get("extrainfo", "")
            cpes = [c.text.strip() for c in svc_el.findall("cpe") if c.text and c.text.strip()] if svc_el is not None else []
            full_prod = f"{product} {version}".strip()
            if extrainfo:
                full_prod += f" ({extrainfo})"

            host_dict["ports"].append({
                "port": port_id,
                "protocol": proto,
                "service": svc_name,
                "product": full_prod or svc_name,
                "product_name": product,
                "version": version,
                "cpe": cpes,
                "state": pstate,
                "tunnel": svc.get("tunnel", ""),
            })
            findings.append(open_port_finding(ip_addr, port_id, proto, svc_name, full_prod, "nmap"))
            for sc_el in port_el.findall("script"):
                findings.extend(evaluate_nse_script(ip_addr, port_id, proto, svc_name, sc_el))

        for sc_el in host_el.findall("hostscript/script"):
            findings.extend(evaluate_nse_script(ip_addr, 0, "ip", "host", sc_el))

        host_dict["alive"] = alive
        hosts.append(host_dict)

    return hosts, findings


# ---------------------------------------------------------------------
# NSE output -> findings
# ---------------------------------------------------------------------

_NSE_NEGATIVE_RE = re.compile(
    r"^\s*(?:ERROR\b|false\s*$|couldn't find|could not |no reply|not vulnerable|nt_status_|server returned|"
    r"unable to |failed to |\(?timeout|authentication required|access denied|sorry)", re.IGNORECASE)
_WEAK_SSH_RE = re.compile(
    r"\b(diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|ssh-dss|arcfour\w*|3des-cbc|blowfish-cbc|cast128-cbc|hmac-md5\S*)", re.IGNORECASE)


def _severity_from_cvss(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"


def _elem_text(node: ET.Element, key: str) -> str:
    el = node.find(f"elem[@key='{key}']")
    return (el.text or "").strip() if el is not None else ""


def evaluate_nse_script(host: str, port: int, proto: str, svc: str, sc_el: ET.Element) -> List[Dict[str, Any]]:
    """Findings of one NSE script.

    The text is partly written by the scanned host, so severity never comes from words found in it: it comes from
    the structured state of Nmap's vulnerability library or from a rule about that specific script.
    """
    script_id = sc_el.get("id", "")
    output = (sc_el.get("output") or "").strip()
    if not output:
        return []
    low = output.lower()
    curated = next((s for s in CURATED_NSE_SCRIPTS if s["id"] == script_id), None)

    def make(severity: str, cvss: float, title: str = "", cves: str = "", description: str = "", remediation: str = "",
             evidence: str = "", signature: str = "", cwe: str = "") -> Dict[str, Any]:
        finding = {
            "host": host,
            "port": port,
            "protocol": proto,
            "service": svc,
            "title": title or (f"{curated['name']} ({script_id})" if curated else f"Nmap NSE: {script_id}"),
            "severity": severity,
            "cvss": cvss,
            "cve_ids": cves,
            "cwe_id": cwe,
            "source_engine": "nmap",
            "description": description or (curated or {}).get("description") or f"Informazioni raccolte dallo script NSE '{script_id}' sul servizio {svc}.",
            "evidence": (evidence or output)[:4000],
            "remediation": remediation or f"Verificare la configurazione del servizio {svc}. Riferimento: https://nmap.org/nsedoc/scripts/{script_id}.html",
            "mitre_tactic": curated["mitre_tactic"] if curated else "Discovery",
            "mitre_technique": curated["mitre_technique"] if curated else "T1046 - Network Service Discovery",
            "ai_insight": f"Rilevato tramite Nmap NSE {script_id}.",
        }
        if signature:
            finding["signature"] = signature
        return finding

    # 1. Vulnerability library: a table with an explicit state
    vulns: List[Dict[str, Any]] = []
    states_seen = False
    for table in sc_el.iter("table"):
        state = _elem_text(table, "state").upper()
        if not state:
            continue
        states_seen = True
        if "NOT VULNERABLE" in state or "VULNERABLE" not in state:
            continue
        likely = state.startswith("LIKELY")
        ids = [e.text or "" for e in table.findall("table[@key='ids']/elem")] + [table.get("key") or ""]
        cves = ", ".join(sorted({c.upper() for i in ids for c in re.findall(r"CVE-\d{4}-\d{4,7}", i, re.IGNORECASE)}))
        cves = cves or (curated or {}).get("cve", "")
        scores = [float(x) for e in table.findall("table[@key='scores']/elem") for x in re.findall(r"\d+(?:\.\d+)?", (e.text or "")[:12])[:1]]
        cvss = (curated or {}).get("cvss") or (max(scores) if scores else 7.5)
        cvss = min(10.0, cvss)
        name = _elem_text(table, "title") or (curated or {}).get("name") or script_id
        desc = " ".join((e.text or "").strip() for e in table.findall("table[@key='description']/elem"))
        vulns.append(make(
            _severity_from_cvss(cvss), cvss, title=f"{name[:200]} ({script_id})", cves=cves,
            description=(desc or name) + (" Esito probabile: da confermare manualmente." if likely else ""),
            remediation="Applicare la correzione del produttore e ripetere la verifica.",
        ))
    if vulns or states_seen:
        return vulns

    # 2. Version-based CVE list: one finding per CVE, each with its own score
    if script_id == "vulners":
        best: Dict[str, float] = {}
        for cve, score in re.findall(r"(CVE-\d{4}-\d{4,7})\s+(\d{1,2}(?:\.\d)?)", output, re.IGNORECASE):
            best[cve.upper()] = max(best.get(cve.upper(), 0.0), min(10.0, float(score)))
        ranked = sorted(best.items(), key=lambda kv: (-kv[1], kv[0]))
        return [make(
            _severity_from_cvss(score), score, title=f"{cve}: versione potenzialmente vulnerabile ({svc})", cves=cve,
            description=f"La versione dichiarata dal servizio {svc} rientra tra quelle affette da {cve}. Correlazione basata sulla versione: "
                        "le distribuzioni Linux correggono spesso le vulnerabilità senza cambiare il numero di versione.",
            remediation="Verificare il livello di patch del pacchetto e aggiornare se necessario.",
            evidence=f"{cve} (CVSS {score})\nhttps://vulners.com/cve/{cve}",
        ) for cve, score in ranked[:25]]

    if _NSE_NEGATIVE_RE.match(output):
        return []

    # 3. Scripts whose output needs reading
    if script_id == "smb2-security-mode":
        if "enabled but not required" in low or "signing disabled" in low:
            return [make("medium", 5.9, title="Firma SMB non obbligatoria (NTLM Relay)", cwe="CWE-347", signature="smb_signing",
                         remediation="Rendere obbligatoria la firma SMB (RequireSecuritySignature) via GPO.")]
        return [make("info", 0.0, title="Modalità di sicurezza SMBv2/3")]
    if script_id == "smb-security-mode":
        if "message_signing: disabled" in low:
            return [make("medium", 5.9, title="Firma SMB non obbligatoria (NTLM Relay)", cwe="CWE-347", signature="smb_signing",
                         remediation="Rendere obbligatoria la firma SMB (RequireSecuritySignature) via GPO.")]
        return [make("info", 0.0)]
    if script_id == "smb-protocols":
        if "smbv1" in low:
            return [make("high", 8.1, title="Protocollo SMBv1 Abilitato", cwe="CWE-327", signature="smbv1",
                         description="Il server accetta SMBv1, protocollo obsoleto alla base di EternalBlue/WannaCry.",
                         remediation="Disabilitare SMBv1 su tutti i sistemi.")]
        return [make("info", 0.0)]
    if script_id == "ssl-enum-ciphers":
        old = [t.get("key", "") for t in sc_el.findall("table") if t.get("key", "").upper() in ("SSLV2", "SSLV3", "TLSV1.0", "TLSV1.1")]
        out = []
        if old:
            out.append(make("medium", 5.9, title="Protocolli TLS/SSL Obsoleti Abilitati", cwe="CWE-326", signature="weak_tls",
                            cves="CVE-2014-3566" if "SSLV3" in [o.upper() for o in old] else "",
                            description=f"Il server accetta: {', '.join(old)}.",
                            remediation="Consentire solo TLS 1.2 e TLS 1.3."))
        grade = re.search(r"least strength:\s*([A-F])", output)
        if grade and grade.group(1) >= "C":
            out.append(make("medium", 5.3, title="Cipher Suite TLS Deboli Abilitate", cwe="CWE-326", signature="weak_ciphers",
                            remediation="Disabilitare le cipher suite con voto C o inferiore (3DES, RC4, export, NULL).",
                            description=f"La cipher suite più debole accettata ha voto {grade.group(1)}."))
        return out or [make("info", 0.0)]
    if script_id == "ssl-cert":
        m = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})", output)
        if m and datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
            return [make("medium", 6.5, title="Certificato TLS Scaduto", cwe="CWE-298", signature="cert_expired",
                         remediation="Rinnovare il certificato e automatizzarne il rinnovo.")]
        return [make("info", 0.0)]
    if script_id == "http-methods":
        m = re.search(r"Potentially risky methods:\s*(.+)", output)
        risky = {x.upper() for x in m.group(1).split()} & {"PUT", "DELETE", "TRACE", "CONNECT"} if m else set()
        if risky:
            return [make("low", 3.7, title="Metodi HTTP Potenzialmente Pericolosi Dichiarati", cwe="CWE-650",
                         description=f"Il server dichiara: {', '.join(sorted(risky))}. La sola dichiarazione non prova che siano utilizzabili.",
                         remediation="Disabilitare i metodi non necessari.")]
        return [make("info", 0.0, title="Metodi HTTP Supportati")]
    if script_id == "ftp-anon":
        if "anonymous ftp login allowed" in low:
            writable = "[nse: writeable]" in low
            return [make("high" if writable else "medium", 8.2 if writable else 5.3, title="Accesso FTP Anonimo Consentito",
                         cwe="CWE-306", signature="ftp_anonymous", remediation="Disabilitare l'accesso anonimo.")]
        return []
    if script_id == "redis-info":
        if re.search(r"^\s*(Version|Operating System|redis_version)\s*:", output, re.MULTILINE):
            return [make("critical", 9.8, title="Database Redis Accessibile Senza Autenticazione", cwe="CWE-306", signature="port:6379/tcp" if port == 6379 else "redis_noauth",
                         remediation="Impostare requirepass/ACL e limitare il bind a 127.0.0.1.")]
        return []
    if script_id == "mongodb-databases":
        if "totalsize" in low or "sizeondisk" in low:
            return [make("critical", 9.8, title="Database MongoDB Accessibile Senza Autenticazione", cwe="CWE-306", signature="port:27017/tcp" if port == 27017 else "mongodb_noauth",
                         remediation="Abilitare security.authorization e limitare l'accesso di rete.")]
        return [make("info", 0.0)]
    if script_id in ("mysql-empty-password", "ms-sql-empty-password"):
        if "empty password" in low or "login success" in low:
            return [make("critical", 9.8, cwe="CWE-521", remediation="Impostare subito una password per gli account indicati.")]
        return []
    if script_id == "dns-recursion":
        return [make("medium", 5.3, cwe="CWE-406", remediation="Consentire la ricorsione solo ai client interni.")] if "appears to be enabled" in low else []
    if script_id == "dns-zone-transfer":
        return [make("medium", 5.3, cwe="CWE-200", remediation="Limitare AXFR ai server DNS secondari.")] if re.search(r"\bSOA\b", output) else []
    if script_id == "rdp-enum-encryption":
        if "native rdp: success" in low or "rdp encryption level: low" in low or "ssl: success" in low:
            return [make("medium", 5.0, title="RDP Accetta Connessioni Senza NLA", cwe="CWE-287", remediation="Rendere obbligatoria la Network Level Authentication.")]
        return [make("info", 0.0)]
    if script_id == "ssh-auth-methods":
        if re.search(r"^\s*(?:\|_?\s*)?(password|keyboard-interactive)\s*$", output, re.MULTILINE):
            return [make("low", 3.7, title="SSH Accetta l'Autenticazione con Password", cwe="CWE-307", remediation="Usare solo chiavi pubbliche.")]
        return [make("info", 0.0)]
    if script_id == "ssh2-enum-algos":
        weak = sorted({w.lower() for w in _WEAK_SSH_RE.findall(output)})
        if weak:
            return [make("low", 3.7, title="Algoritmi SSH Obsoleti Abilitati", cwe="CWE-327", description=f"Algoritmi deboli offerti: {', '.join(weak)}.",
                         remediation="Rimuovere gli algoritmi indicati da sshd_config.")]
        return [make("info", 0.0)]
    if script_id == "smb-enum-shares":
        shares = [s for s in re.split(r"\n(?=\s*\\\\)", output) if re.search(r"Anonymous access:\s*READ", s) and "IPC$" not in s.split("\n")[0].upper()]
        if shares:
            writable = any(re.search(r"Anonymous access:\s*READ/WRITE", s) for s in shares)
            return [make("high" if writable else "medium", 8.2 if writable else 5.3, title="Condivisioni SMB Accessibili in Anonimo", cwe="CWE-306",
                         evidence="\n".join(shares), remediation="Rimuovere l'accesso anonimo/Guest dalle condivisioni.")]
        return [make("info", 0.0)]
    if script_id in ("http-sql-injection", "http-stored-xss", "http-dombased-xss", "http-csrf", "ftp-vsftpd-backdoor"):
        severity, cvss = (curated["severity"], curated["cvss"]) if curated else ("medium", 6.1)
        note = "Riscontro euristico dello script: confermare manualmente prima di considerarlo una vulnerabilità."
        if script_id in ("http-csrf", "http-sql-injection"):
            severity, cvss = "medium" if script_id == "http-sql-injection" else "low", 5.3 if script_id == "http-sql-injection" else 3.5
        return [make(severity, cvss, description=f"{(curated or {}).get('description', '')} {note}".strip())]

    if "vuln" in script_id and re.search(r"(?<!NOT )\bVULNERABLE\b", output):
        return [make("medium", 5.0, cves=(curated or {}).get("cve", ""), description="Lo script segnala una possibile vulnerabilità in forma testuale: confermare manualmente.")]

    # 4. Everything else is information
    return [make("info", 0.0)] if len(output) >= 10 else []


async def _run_install_cmd(cmd: List[str], timeout: float = 180.0) -> Tuple[int, str]:
    try:
        res = await run_process(cmd, timeout=timeout)
    except OSError as exc:
        return 1, str(exc)
    out = f"{res.text}\n{res.error_tail(2000)}".strip()
    return (1 if res.timed_out or res.returncode is None else res.returncode), out


async def _nmap_zip_sha256(zip_filename: str) -> str:
    """SHA256 from the digest file nmap.org publishes for each release."""
    async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
        resp = await client.get(f"https://nmap.org/dist/sigs/{zip_filename}.digest.txt", headers={"User-Agent": "UrielScan-Installer/1.0"})
    m = re.search(r"SHA256 = ([0-9A-Fa-f\s]{64,120}?)(?=\n\S|\Z)", resp.text) if resp.status_code == 200 else None
    digest = re.sub(r"\s+", "", m.group(1)).lower() if m else ""
    if len(digest) != 64:
        raise RuntimeError(f"No published SHA-256 for {zip_filename}: automatic install refused.")
    return digest


async def install_nmap() -> Dict[str, Any]:
    """Automatically installs Nmap (native package manager or portable ZIP in bin/nmap) if missing."""
    det = detect_nmap()
    if det["installed"]:
        return {
            "success": True,
            "version": det["version"],
            "path": det["path"],
            "nse_count": det["nse_count"],
            "message": f"Nmap already installed: {det['path']} (v{det['version']})",
        }

    system = platform.system()
    try:
        if system == "Windows":
            # 1. Try winget silently if available
            if shutil.which("winget"):
                rc, _ = await _run_install_cmd([
                    "winget", "install", "--id", "Insecure.Nmap", "--exact",
                    "--silent", "--accept-package-agreements", "--accept-source-agreements",
                ], timeout=180.0)
                det = detect_nmap()
                if rc == 0 and det["installed"]:
                    return {
                        "success": True,
                        "version": det["version"],
                        "path": det["path"],
                        "nse_count": det["nse_count"],
                        "message": f"Nmap v{det['version']} installed via winget.",
                    }

            # 2. Portable official Nmap Win32 ZIP fallback in bin/nmap (no admin required)
            dist_url = "https://nmap.org/dist/"
            zip_filename = "nmap-7.92-win32.zip"
            try:
                async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
                    resp = await client.get(dist_url, headers={"User-Agent": "UrielScan-Installer/1.0"})
                    if resp.status_code == 200:
                        matches = sorted(
                            set(re.findall(r"nmap-[0-9.]+-win32\.zip", resp.text)),
                            key=lambda n: [int(x) for x in re.findall(r"\d+", n.split("-")[1])],
                        )
                        if matches:
                            zip_filename = matches[-1]
            except Exception:
                pass

            zip_path = BIN_DIR / "nmap_download.zip"
            nmap_dest = BIN_DIR / "nmap"
            await stream_download(
                f"{dist_url}{zip_filename}", zip_path, timeout=240.0, expected_sha256=await _nmap_zip_sha256(zip_filename),
            )
            try:
                safe_extract_zip(zip_path, nmap_dest)
            finally:
                if zip_path.exists():
                    zip_path.unlink(missing_ok=True)

        elif system == "Linux":
            prefix = [] if getattr(os, "geteuid", lambda: 1)() == 0 else (["sudo", "-n"] if shutil.which("sudo") else [])
            if shutil.which("apt-get"):
                await _run_install_cmd(prefix + ["apt-get", "update", "-qq"])
                await _run_install_cmd(prefix + ["apt-get", "install", "-y", "nmap"])
            elif shutil.which("dnf"):
                await _run_install_cmd(prefix + ["dnf", "install", "-y", "nmap"])
            elif shutil.which("yum"):
                await _run_install_cmd(prefix + ["yum", "install", "-y", "nmap"])
            elif shutil.which("pacman"):
                await _run_install_cmd(prefix + ["pacman", "-Sy", "--noconfirm", "nmap"])
            elif shutil.which("apk"):
                await _run_install_cmd(prefix + ["apk", "add", "--no-cache", "nmap", "nmap-scripts"])
            elif shutil.which("zypper"):
                await _run_install_cmd(prefix + ["zypper", "--non-interactive", "install", "nmap"])

        elif system == "Darwin" and shutil.which("brew"):
            await _run_install_cmd(["brew", "install", "nmap"], timeout=240.0)

    except Exception as exc:
        return {
            "success": False,
            "version": "",
            "path": "",
            "nse_count": 0,
            "message": f"Nmap auto-install failed: {exc}",
        }

    det = detect_nmap()
    if det["installed"]:
        return {
            "success": True,
            "version": det["version"],
            "path": det["path"],
            "nse_count": det["nse_count"],
            "message": f"Nmap v{det['version']} installed in {det['path']} ({det['nse_count']} NSE scripts).",
        }
    return {
        "success": False,
        "version": "",
        "path": "",
        "nse_count": 0,
        "message": f"Automatic Nmap installation on {system} could not complete automatically.",
    }

