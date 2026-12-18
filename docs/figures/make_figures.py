import json, os
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle
from matplotlib import font_manager

plt.rcParams['font.family'] = 'DejaVu Serif'
plt.rcParams['font.size'] = 11
HERE = os.path.dirname(os.path.abspath(__file__))

SEV_COLOR = {'Critical': '#7f1d1d', 'High': '#c2410c', 'Medium': '#b45309', 'Low': '#15803d', 'None': '#64748b'}

def draw_dfd():
    fig, ax = plt.subplots(figsize=(10, 6.4))
    ax.set_xlim(0, 100); ax.set_ylim(0, 64); ax.axis('off')

    def box(x, y, w, h, text, fc, ec='#1f2937', style='round', fs=10, tc='#0f172a'):
        p = FancyBboxPatch((x, y), w, h,
                           boxstyle=('round,pad=0.3,rounding_size=1.2' if style == 'round' else 'square,pad=0.2'),
                           linewidth=1.4, edgecolor=ec, facecolor=fc)
        ax.add_patch(p)
        ax.text(x + w / 2, y + h / 2, text, ha='center', va='center', fontsize=fs, color=tc, wrap=True)

    def store(x, y, w, h, text, fc='#eef2ff'):
        ax.add_patch(Rectangle((x, y), w, h, linewidth=0, facecolor=fc))
        ax.plot([x, x + w], [y, y], color='#1f2937', lw=1.4)
        ax.plot([x, x + w], [y + h, y + h], color='#1f2937', lw=1.4)
        ax.text(x + w / 2, y + h / 2, text, ha='center', va='center', fontsize=9.5, color='#0f172a')

    def arrow(x1, y1, x2, y2, text='', off=1.6, color='#334155'):
        a = FancyArrowPatch((x1, y1), (x2, y2), arrowstyle='-|>', mutation_scale=12,
                            lw=1.2, color=color, shrinkA=2, shrinkB=2)
        ax.add_patch(a)
        if text:
            ax.text((x1 + x2) / 2, (y1 + y2) / 2 + off, text, ha='center', va='center',
                    fontsize=8.2, color='#1e293b')

    ax.add_patch(Rectangle((20, 2), 78, 60, fill=False, linestyle=(0, (6, 4)), edgecolor='#b91c1c', lw=1.6))
    ax.text(21.5, 60.4, 'Межа довіри: мережевий периметр (127.0.0.1)', color='#b91c1c', fontsize=9)
    ax.add_patch(Rectangle((60, 6), 36, 40, fill=False, linestyle=(0, (3, 3)), edgecolor='#2563eb', lw=1.4))
    ax.text(61.5, 44.4, 'Межа довіри: сервер застосунку', color='#2563eb', fontsize=9)

    box(2, 28, 15, 9, 'Клієнт\n(HTTP / браузер)', '#f1f5f9', style='square', fs=9.5)

    box(30, 27, 22, 12, 'P1. Express API\n(маршрути /api/*)', '#dbeafe', fs=10)

    box(64, 48, 30, 6.5, 'hashing · auth · tokens · encryption', '#fae8ff', fs=9, tc='#6b21a8')

    store(64, 34, 30, 7, 'D1. Користувачі (хеші паролів)')
    store(64, 24, 30, 7, 'D2. Нотатки (шифротекст)')
    store(64, 14, 30, 7, 'D3. Токени скидання')

    arrow(17, 33, 30, 33, 'облікові дані / JWT')
    arrow(30, 31, 17, 29, 'токен / дані', off=-2.4)
    arrow(52, 35, 64, 37.5, 'хеш')
    arrow(52, 32, 64, 27.5, 'шифротекст')
    arrow(52, 29, 64, 17.5, 'reset-токен')
    arrow(52, 38, 64, 50, 'виклик крипто')

    fig.savefig(os.path.join(HERE, 'fig_dfd.png'), dpi=170, bbox_inches='tight')
    plt.close(fig)

def draw_cvss():
    data = json.load(open(os.path.join(HERE, 'cvss.json')))
    data = sorted(data, key=lambda d: d['score'])
    labels = [f"{d['id']}: {d['name']}" for d in data]
    scores = [d['score'] for d in data]
    colors = [SEV_COLOR[d['severity']] for d in data]
    fig, ax = plt.subplots(figsize=(10, 4.2))
    bars = ax.barh(labels, scores, color=colors, edgecolor='#1f2937', linewidth=0.6, height=0.6)
    for b, d in zip(bars, data):
        ax.text(b.get_width() + 0.12, b.get_y() + b.get_height() / 2,
                f"{d['score']}  ({d['severity']})", va='center', fontsize=9.5, color='#0f172a')
    for x, lbl in [(4.0, 'Medium'), (7.0, 'High'), (9.0, 'Critical')]:
        ax.axvline(x, color='#94a3b8', ls=':', lw=1)
    ax.set_xlim(0, 11); ax.set_xlabel('Базова оцінка CVSS 3.1')
    ax.spines[['top', 'right']].set_visible(False)
    fig.savefig(os.path.join(HERE, 'fig_cvss.png'), dpi=170, bbox_inches='tight')
    plt.close(fig)

def draw_before_after():
    cats = ['SAST\n(Semgrep)', 'SCA\n(high, рантайм)', 'Секрети\n(gitleaks)', 'Регресійні тести\n(невдалі)']
    before = [7, 1, 2, 6]
    after = [0, 0, 0, 0]
    import numpy as np
    x = np.arange(len(cats)); w = 0.38
    fig, ax = plt.subplots(figsize=(9, 4.2))
    b1 = ax.bar(x - w / 2, before, w, label='До усунення', color='#b91c1c', edgecolor='#1f2937', lw=0.6)
    b2 = ax.bar(x + w / 2, after, w, label='Після усунення', color='#15803d', edgecolor='#1f2937', lw=0.6)
    for bars in (b1, b2):
        for b in bars:
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.08, int(b.get_height()),
                    ha='center', va='bottom', fontsize=10)
    ax.set_xticks(x); ax.set_xticklabels(cats)
    ax.set_ylabel('Кількість знахідок'); ax.set_ylim(0, 8)
    ax.legend(); ax.spines[['top', 'right']].set_visible(False)
    fig.savefig(os.path.join(HERE, 'fig_before_after.png'), dpi=170, bbox_inches='tight')
    plt.close(fig)

def draw_ecb():
    import numpy as np
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4))
    rng = np.random.default_rng(13)

    block_colors_ecb = ['#1d4ed8', '#1d4ed8', '#1d4ed8', '#9333ea']
    gcm = [tuple(rng.random(3) * 0.7 + 0.15) for _ in range(4)]
    for ax, title, cols in [(axes[0], 'AES-128-ECB (вразливо)', block_colors_ecb),
                            (axes[1], 'AES-256-GCM (виправлено)', gcm)]:
        for i, c in enumerate(cols):
            ax.add_patch(Rectangle((i, 0), 0.92, 1, facecolor=c, edgecolor='#0f172a', lw=0.8))
        ax.set_xlim(-0.2, len(cols) + 0.2); ax.set_ylim(-0.2, 1.4); ax.axis('off')
        ax.set_title(title, fontsize=10.5)
        ax.text(len(cols) / 2, 1.22, '«AAAA»·«AAAA»·«AAAA»·«B»  →  блоки шифротексту',
                ha='center', fontsize=8.2, color='#334155')
    fig.savefig(os.path.join(HERE, 'fig_ecb.png'), dpi=170, bbox_inches='tight')
    plt.close(fig)

def draw_attacktree():
    fig, ax = plt.subplots(figsize=(10, 5.6))
    ax.set_xlim(0, 100); ax.set_ylim(0, 56); ax.axis('off')

    def node(x, y, w, h, text, fc, fs=9):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0.3,rounding_size=1.0',
                                    linewidth=1.3, edgecolor='#1f2937', facecolor=fc))
        ax.text(x + w / 2, y + h / 2, text, ha='center', va='center', fontsize=fs, color='#0f172a')

    def line(x1, y1, x2, y2):
        ax.plot([x1, x2], [y1, y2], color='#475569', lw=1.1)

    node(30, 48, 40, 6, 'МЕТА: отримати права адміністратора\n(доступ до даних усіх користувачів)', '#fee2e2', 9.5)
    ax.text(50, 45.5, 'вузол «АБО» (взаємозамінні шляхи)', ha='center', fontsize=8, color='#b91c1c')

    paths = [
        (2, 30, '#dbeafe', 'Шлях A\nПідробити ПІДПИСАНИЙ\nJWT відомим секретом', 'V2 (9.1)'),
        (27, 30, '#dbeafe', 'Шлях B\nПідробити токен БЕЗ\nперевірки підпису', 'V5 (9.1)'),
        (52, 30, '#dbeafe', 'Шлях C\nЗахопити акаунт через\nпередбачуваний reset-токен', 'V4 (7.4)'),
        (77, 30, '#dbeafe', 'Шлях D\nВідновити пароль адміна\nофлайн із гешу', 'V1 (5.9)'),
    ]
    for x, y, fc, t, _ in paths:
        node(x, y, 21, 8, t, fc, 8.6)
        line(50, 48, x + 10.5, y + 8)

    node(2, 16, 21, 6, 'Секрет у коді\n(публічний репозиторій)', '#dcfce7', 8.2)
    line(12.5, 30, 12.5, 22)
    node(27, 16, 21, 6, 'Сервер викликає\njwt.decode()', '#dcfce7', 8.2)
    line(37.5, 30, 37.5, 22)
    node(52, 16, 21, 6, 'Токен = час + Math.random\n(вузьке вікно)', '#dcfce7', 8.2)
    line(62.5, 30, 62.5, 22)

    node(77, 16, 21, 6, 'Доступ до дампу БД\n(І)  +  MD5 без солі', '#fef9c3', 8.2)
    line(87.5, 30, 87.5, 22)
    ax.text(87.5, 13.5, 'вузол «І»', ha='center', fontsize=7.5, color='#a16207')

    node(30, 4, 40, 6, 'Легітимний вхід / доступ до /api/admin\nяк адміністратор', '#ede9fe', 9)
    for x in (12.5, 37.5, 62.5, 87.5):
        line(x, 16, 50, 10)

    fig.savefig(os.path.join(HERE, 'fig_attacktree.png'), dpi=170, bbox_inches='tight')
    plt.close(fig)

if __name__ == '__main__':
    draw_dfd(); draw_cvss(); draw_before_after(); draw_ecb(); draw_attacktree()
    print('figures written:', [f for f in os.listdir(HERE) if f.endswith('.png')])
