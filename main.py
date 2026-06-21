from app.core.headers import parse_headers
from app.core.urls import extract_and_analyze_urls
from app.core.scorer import calculate_phishing_score
from app.utils.osint import check_domain_existence

def main():
    eml_file = "data/samples/sample_phishing.eml"
    
    # 1. Analyse des En-têtes
    msg, headers_report = parse_headers(eml_file)
    
    # 2. Analyse des URLs
    urls_report = extract_and_analyze_urls(msg)
    
    # 3. Analyse OSINT (Vérification DNS réelle)
    osint_report = check_domain_existence(headers_report["return_path"])
    
    # 4. Calcul du score final enrichi
    risk_assessment = calculate_phishing_score(headers_report, urls_report, osint_report)
    
    # AFFICHAGE DU RAPPORT FINAL
    print("\n" + "="*60)
    print("      RAPPORT D'ANALYSE CYBER SÉCURITÉ - PHISHING      ")
    print("="*60)
    print(f"📁 Fichier Analysé  : {eml_file}")
    print(f"Sujet de l'Email : {headers_report['subject']}")
    print(f"Expéditeur Apparent : {headers_report['from']}")
    print("-"*60)
    print(f"SCORE DE RISQUE  : {risk_assessment['final_score']} / 100")
    print(f"VERDICT FINAL    : {risk_assessment['verdict']}")
    print("-"*60)
    print("FACTEURS DE RISQUE DÉTECTÉS :")
    for reason in risk_assessment["reasons"]:
        print(f"  [X] {reason}")
    if osint_report["exists"]:
        print(f"  [🌐] Résolution DNS réussie pour l'émetteur : {osint_report['ip']}")
    print("-"*60)
    print("LISTE DES LIENS EXTRAITS :")
    for url in urls_report["detected_urls"]:
        print(f"  • {url}")
    print("="*60 + "\n")

if __name__ == "__main__":
    main()
