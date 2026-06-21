def calculate_phishing_score(headers_report, urls_report, osint_report):
    """Calcule un score de risque de phishing global de 0 à 100 incluant l'analyse OSINT."""
    score = 0
    reasons = []

    # 1. Évaluation des critères de l'émetteur
    if headers_report.get("is_spoofed"):
        score += 35
        reasons.append("Usurpation d'identité détectée (From != Return-Path) [+35]")
        
    if headers_report.get("spf_fail"):
        score += 25
        reasons.append("Échec de la validation de sécurité SPF du domaine [+25]")

    # 2. Évaluation OSINT (Nouveau)
    if not osint_report.get("exists"):
        score += 40
        reasons.append(f"Alerte OSINT : Le domaine émetteur n'existe pas sur Internet ({osint_report.get('error')}) [+40]")

    # 3. Évaluation des critères des liens cliquables
    if urls_report.get("has_ip_link"):
        score += 30
        reasons.append("Présence d'un lien direct utilisant une adresse IP numérique [+30]")
        
    if urls_report.get("has_suspicious_keywords"):
        score += 20
        reasons.append("Présence de mots-clés trompeurs (ex: paypal, secure, login) dans les URLs [+20]")

    score = min(score, 100)

    if score >= 70:
        verdict = "CRITIQUE (Risque de Phishing très élevé)"
    elif score >= 35:
        verdict = "MODÉRÉ (Comportement suspect à analyser)"
    else:
        verdict = "FAIBLE (✅ Email légitime ou peu risqué)"

    return {
        "final_score": score,
        "verdict": verdict,
        "reasons": reasons
    }
