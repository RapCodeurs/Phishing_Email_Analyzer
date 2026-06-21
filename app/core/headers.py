import email
from email import policy
from email.parser import BytesParser
import re

def parse_headers(eml_path):
    """Analyse les en-têtes de l'email pour détecter les anomalies de sécurité."""
    with open(eml_path, 'rb') as f:
        msg = BytesParser(policy=policy.default).parse(f)
        
    headers_info = {
        "from": msg['from'] or "",
        "return_path": msg['return-path'] or "",
        "subject": msg['subject'] or "",
        "auth_results": msg['authentication-results'] or "",
        "is_spoofed": False,
        "spf_fail": False
    }
    
    # 1. Détection de Spoofing (From vs Return-Path)
    # Extraction des adresses e-mail entre les chevrons < >
    from_email = re.search(r'[\w\.-]+@[\w\.-]+', headers_info["from"])
    return_email = re.search(r'[\w\.-]+@[\w\.-]+', headers_info["return_path"])
    
    if from_email and return_email:
        if from_email.group(0).lower() != return_email.group(0).lower():
            headers_info["is_spoofed"] = True
            
    # 2. Vérification du statut SPF
    if "spf=fail" in headers_info["auth_results"].lower():
        headers_info["spf_fail"] = True
        
    return msg, headers_info
