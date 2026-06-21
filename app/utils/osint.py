import socket
import re

def check_domain_existence(email_address):
    """Effectue une vérification DNS réelle pour voir si le domaine de l'expéditeur existe."""
    # Extraction du domaine après le symbole @
    domain_match = re.search(r'@([\w\.-]+)', email_address)
    if not domain_match:
        return {"exists": False, "ip": None, "error": "Format d'email invalide"}
        
    domain = domain_match.group(1).strip(">")
    
    try:
        # Requête DNS réelle (Résolution de nom)
        ip_address = socket.gethostbyname(domain)
        return {"exists": True, "ip": ip_address, "error": None}
    except (socket.gaierror, socket.timeout):
        # Le domaine n'existe pas ou ne répond pas
        return {"exists": False, "ip": None, "error": "Domaine introuvable ou inexistant"}
