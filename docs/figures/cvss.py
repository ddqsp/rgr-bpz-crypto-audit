import math, json

AV = {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.20}
AC = {'L': 0.77, 'H': 0.44}
PR_U = {'N': 0.85, 'L': 0.62, 'H': 0.27}
PR_C = {'N': 0.85, 'L': 0.68, 'H': 0.50}
UI = {'N': 0.85, 'R': 0.62}
CIA = {'H': 0.56, 'L': 0.22, 'N': 0.0}

def roundup(x):
    return math.ceil(x * 10) / 10.0

def base_score(vec):
    p = dict(kv.split(':') for kv in vec.replace('CVSS:3.1/', '').split('/'))
    scope_changed = p['S'] == 'C'
    iss = 1 - (1 - CIA[p['C']]) * (1 - CIA[p['I']]) * (1 - CIA[p['A']])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        pr = PR_C[p['PR']]
    else:
        impact = 6.42 * iss
        pr = PR_U[p['PR']]
    expl = 8.22 * AV[p['AV']] * AC[p['AC']] * pr * UI[p['UI']]
    if impact <= 0:
        return 0.0
    if scope_changed:
        return roundup(min(1.08 * (impact + expl), 10))
    return roundup(min(impact + expl, 10))

def severity(s):
    if s == 0: return 'None'
    if s < 4.0: return 'Low'
    if s < 7.0: return 'Medium'
    if s < 9.0: return 'High'
    return 'Critical'

VULNS = [
    ('V1', 'Слабке хешування паролів (MD5 без солі)', 'CWE-916',
     'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N'),
    ('V2', 'Жорстко закодований секрет JWT', 'CWE-798',
     'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N'),
    ('V3', 'AES-128-ECB без IV та цілісності', 'CWE-327',
     'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:H/A:N'),
    ('V4', 'Передбачуваний токен скидання пароля', 'CWE-330',
     'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N'),
    ('V5', 'Відсутня перевірка підпису JWT', 'CWE-347',
     'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N'),
]

if __name__ == '__main__':
    out = []
    for vid, name, cwe, vec in VULNS:
        s = base_score(vec)
        out.append({'id': vid, 'name': name, 'cwe': cwe, 'vector': vec,
                    'score': s, 'severity': severity(s)})
        print(f'{vid}  {s:>4}  {severity(s):8}  {cwe:8}  {vec}')
    json.dump(out, open('/home/claude/rgr-bpz-crypto-audit/docs/figures/cvss.json', 'w'),
              ensure_ascii=False, indent=2)
