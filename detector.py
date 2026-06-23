import re
from urllib.parse import urlparse

DEFAULT_KEYWORDS = [
    'urgent',
    'verify account',
    'click here',
    'password',
    'free money',
    'winner',
    'account suspended',
    'confirm',
    'bank',
    'social security',
    'ssn',
    'login',
    'reset password',
    'security alert',
    'billing',
    'invoice',
    'account locked',
    'unauthorized',
    'verify identity',
]

SUSPICIOUS_PHRASES = [
    'reset your password',
    'verify your information',
    'update billing',
    'click the link below',
    'security update',
    'payment required',
    'verify account details',
    'suspend your account',
    'confirm your identity',
]

KNOWN_BRANDS = [
    'Microsoft',
    'Google',
    'Apple',
    'Amazon',
    'PayPal',
    'Netflix',
    'Bank of America',
    'Wells Fargo',
    'Chase',
    'Citibank',
]

URL_REGEX = r"(https?://[^\s]+|www\.[^\s]+)"


def extract_urls(text):
    return re.findall(URL_REGEX, text, flags=re.IGNORECASE)


def normalize_netloc(url):
    if not url.lower().startswith(('http://', 'https://')):
        url = 'http://' + url
    try:
        return urlparse(url).netloc.lower()
    except Exception:
        return url.lower()


def find_keywords(text, keywords=DEFAULT_KEYWORDS):
    lower = text.lower()
    found = []
    for k in keywords:
        if k.lower() in lower:
            found.append(k)
    return found


def find_suspicious_phrases(text, phrases=SUSPICIOUS_PHRASES):
    lower = text.lower()
    found = []
    for phrase in phrases:
        if phrase in lower:
            found.append(phrase)
    return found


def find_brand_mentions(text, brands=KNOWN_BRANDS):
    lower = text.lower()
    found = []
    for brand in brands:
        if re.search(r'\b' + re.escape(brand.lower()) + r'\b', lower):
            found.append(brand)
    return found


def analyze_url(url):
    details = []
    netloc = normalize_netloc(url)
    path = urlparse(url if url.lower().startswith(('http://', 'https://')) else 'http://' + url).path or ''
    query = urlparse(url if url.lower().startswith(('http://', 'https://')) else 'http://' + url).query or ''

    if '@' in url or '%20' in url:
        details.append('URL contains suspicious encoding or @ symbol')
    if len(netloc) > 50 or netloc.count('.') > 4 or '-' * 3 in netloc:
        details.append('Domain has abnormal structure or length')
    if netloc.startswith('xn--'):
        details.append('Punycode domain looks suspicious')
    if not netloc.startswith('https') and not url.lower().startswith('https://'):
        details.append('Non-HTTPS link detected')
    if re.search(r'login|verify|secure|account|update', path + query, flags=re.IGNORECASE):
        details.append('URL path includes common phishing action keywords')
    return details


def build_advice(score):
    if score >= 25:
        return [
            'High risk detected: this message likely contains phishing content.',
            'Do not click links or download attachments.',
            'Verify the sender with a trusted channel and delete the message if suspicious.',
        ]
    if score >= 10:
        return [
            'Medium risk detected: proceed with caution.',
            'Confirm the sender before interacting and avoid sensitive actions.',
        ]
    return [
        'Low risk detected: still stay cautious with unexpected messages.',
        'Always verify links and sender details before taking action.',
    ]


def score_risk(text, keywords=DEFAULT_KEYWORDS):
    score = 0
    reasons = []

    found_keywords = find_keywords(text, keywords)
    if found_keywords:
        kw_points = 4 * len(found_keywords)
        score += kw_points
        reasons.append(f"Keywords: {', '.join(found_keywords)} (+{kw_points})")

    found_phrases = find_suspicious_phrases(text)
    if found_phrases:
        phrase_points = 5 * len(found_phrases)
        score += phrase_points
        reasons.append(f"Suspicious phrases: {', '.join(found_phrases)} (+{phrase_points})")

    found_brands = find_brand_mentions(text)
    if found_brands and found_phrases:
        brand_points = 4 * len(found_brands)
        score += brand_points
        reasons.append(f"Brand impersonation clues: {', '.join(found_brands)} (+{brand_points})")

    urls = extract_urls(text)
    if urls:
        url_points = 8 * len(urls)
        score += url_points
        reasons.append(f"URLs found: {', '.join(urls)} (+{url_points})")

        for u in urls:
            url_details = analyze_url(u)
            for detail in url_details:
                score += 4
                reasons.append(f"{detail}: {u} (+4)")

    if re.search(r'!{2,}', text):
        score += 4
        reasons.append('Multiple exclamation marks (+4)')

    if re.search(r'\b(urgent|immediately|asap|now)\b', text, flags=re.IGNORECASE):
        score += 3
        reasons.append('Urgency wording (+3)')

    if re.search(r'\b(free money|winner|congratulations|prize|cash bonus|gift card)\b', text, flags=re.IGNORECASE):
        score += 4
        reasons.append('Financial lure wording (+4)')

    if re.search(r'\b(attachment|invoice|receipt|document)\b', text, flags=re.IGNORECASE):
        score += 2
        reasons.append('Attachment or invoice indicator (+2)')

    if score >= 30:
        risk = 'High'
    elif score >= 12:
        risk = 'Medium'
    else:
        risk = 'Low'

    verdict = 'Phishing' if score >= 12 else 'Safe'
    advice = build_advice(score)

    return {
        'score': score,
        'risk': risk,
        'verdict': verdict,
        'keywords': found_keywords,
        'phrases': found_phrases,
        'brands': found_brands,
        'urls': urls,
        'reasons': reasons,
        'advice': advice,
    }


if __name__ == '__main__':
    print('Phishing Email Detector — CLI')
    print('Paste the email content (end with an empty line):')
    lines = []
    try:
        while True:
            line = input()
            if line.strip() == '' and lines:
                break
            lines.append(line)
    except EOFError:
        pass
    text = '\n'.join(lines).strip()
    if not text:
        print('No input provided.')
    else:
        result = score_risk(text)
        print('\nResult:')
        print(f"Verdict: {result['verdict']}")
        print(f"Risk level: {result['risk']}")
        print(f"Score: {result['score']}")
        if result['keywords']:
            print('Detected keywords:', ', '.join(result['keywords']))
        if result['urls']:
            print('Detected URLs:', ', '.join(result['urls']))
        if result['reasons']:
            print('\nReasons:')
            for r in result['reasons']:
                print('-', r)
