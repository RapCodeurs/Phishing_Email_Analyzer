from bs4 import BeautifulSoup
import re
import tldextract

def extract_and_analyze_urls(msg):
    """Extrait les liens du corps du mail et analyse leur niveau de risque."""
    urls_report = {
        "detected_urls": [],
        "has_ip_link": False,
        "has_suspicious_keywords": False,
        "risky_urls_count": 0
    }
    
    html_content = ""
    
    # Récupération du corps HTML de l'email
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/html":
                html_content = part.get_payload(decode=True).decode(part.get_content_charset() or 'utf-8', errors='ignore')
                break
    else:
        if msg.get_content_type() == "text/html":
            html_content = msg.get_payload(decode=True).decode(msg.get_content_charset() or 'utf-8', errors='ignore')

    if not html_content:
        return urls_report

    # Extraction des attributs href grâce à BeautifulSoup
    soup = BeautifulSoup(html_content, 'html.parser')
    links = [a.get('href') for a in soup.find_all('a') if a.get('href')]
    
    # Mots-clés fréquemment utilisés pour piéger les utilisateurs
    suspicious_keywords = ["paypal", "secure", "login", "verify", "update", "signin", "bank", "account"]
    
    for url in links:
        # On ne traite que les vrais liens HTTP/HTTPS
        if not url.startswith(("http://", "https://")):
            continue
            
        urls_report["detected_urls"].append(url)
        is_url_risky = False
        
        # Détection 1 : Utilisation d'une adresse IP comme hôte
        # Pattern pour détecter une structure de type http://123.45.67
        if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            urls_report["has_ip_link"] = True
            is_url_risky = True
            
        # Détection 2 : Analyse du domaine et des mots-clés frauduleux
        extracted = tldextract.extract(url)
        domain_full = f"{extracted.subdomain}.{extracted.domain}"
        
        for keyword in suspicious_keywords:
            if keyword in domain_full.lower():
                urls_report["has_suspicious_keywords"] = True
                is_url_risky = True
                
        if is_url_risky:
            urls_report["risky_urls_count"] += 1
            
    return urls_report
