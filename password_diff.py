"""Compare Bitwarden and Passwords.app exports and write a CSV of picked entries.

The report command writes an HTML page that shows the overlap between the two
exports. The apply command writes a CSV that holds only the entries picked on
that page.

Usage:
  python3 -I password_diff.py report bitwarden.csv apple.csv report.html
  (Open report.html in a browser, pick entries, and click "Save selection"
  to get selection.json.)
  python3 -I password_diff.py apply  bitwarden.csv selection.json bitwarden-import.csv

The script never uses the network. The HTML report contains no passwords, no
note bodies, and no TOTP secrets.
"""

import csv, hashlib, json, sys
from urllib.parse import urlsplit

# A minimal list of second-level labels under which domains are registered at
# the third level, such as co.jp.
SECOND_LEVEL = {
    "co",
    "ne",
    "or",
    "ac",
    "go",
    "ed",
    "gr",
    "lg",
    "com",
    "net",
    "org",
    "gov",
    "edu",
}


def host(u):
    u = (u or "").split(",")[0].strip()
    if not u:
        return ""
    if "://" not in u:
        u = "https://" + u
    try:
        h = (urlsplit(u).hostname or "").lower()
    except ValueError:
        return ""
    return h[4:] if h.startswith("www.") else h


def base(h):
    parts = h.split(".")
    if len(parts) >= 3 and parts[-2] in SECOND_LEVEL and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def user(s):
    return (s or "").strip().lower()


def digest(s):
    return hashlib.sha256((s or "").encode()).hexdigest()


def read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        r = csv.DictReader(f)
        return list(r), r.fieldnames


def file_sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def report(bw_path, apple_path, out_path):
    bw, _ = read_csv(bw_path)
    apple, _ = read_csv(apple_path)

    exact, by_base = {}, {}
    for a in apple:
        h = host(a.get("URL"))
        info = {
            "title": a.get("Title", ""),
            "host": h,
            "user": a.get("Username", ""),
            "pw": digest(a.get("Password")),
            "totp": bool((a.get("OTPAuth") or "").strip()),
        }
        exact.setdefault((h, user(info["user"])), []).append(info)
        by_base.setdefault((base(h), user(info["user"])), []).append(info)

    items = []
    for i, r in enumerate(bw):
        t = r.get("type")
        h = host(r.get("login_uri"))
        it = {
            "id": i,
            "type": t,
            "name": r.get("name", ""),
            "folder": r.get("folder", ""),
            "host": h,
            "user": r.get("login_username", ""),
            "totp": bool((r.get("login_totp") or "").strip()),
            "notes": bool((r.get("notes") or "").strip()),
            "matches": [],
        }
        if t == "note":
            it["group"] = "note"
        elif t != "login":
            it["group"] = "other"
        else:
            key = (h, user(it["user"]))
            m = exact.get(key) if h else None
            if m:
                it["group"] = "same"
            else:
                m = by_base.get((base(h), key[1])) if h else None
                it["group"] = "similar" if m else "only"
            pw = digest(r.get("login_password"))
            for a in m or []:
                it["matches"].append(
                    {
                        "title": a["title"],
                        "host": a["host"],
                        "user": a["user"],
                        "pw_same": a["pw"] == pw,
                        "totp": a["totp"],
                    }
                )
        items.append(it)

    data = {
        "source": file_sha256(bw_path),
        "apple_count": len(apple),
        "items": items,
    }
    payload = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    page = TEMPLATE.replace("__DATA__", payload)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(page)

    counts = {}
    for it in items:
        counts[it["group"]] = counts.get(it["group"], 0) + 1
    print(f"Passwords.app: {len(apple)} 件 / Bitwarden: {len(bw)} 件")
    for g, label in GROUPS:
        print(f"  {label}: {counts.get(g, 0)} 件")
    print(f"{out_path} を書き出しました")


def apply(bw_path, sel_path, out_path):
    bw, fields = read_csv(bw_path)
    with open(sel_path, encoding="utf-8") as f:
        sel = json.load(f)
    if sel.get("source") != file_sha256(bw_path):
        sys.exit(
            "selection.json は別の Bitwarden CSV から作られています。report からやり直してください"
        )
    ids = sorted(set(int(i) for i in sel.get("ids", [])))
    rows = [bw[i] for i in ids if 0 <= i < len(bw)]
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} 件を {out_path} に書き出しました")


GROUPS = [
    ("only", "Bitwarden にだけある"),
    ("similar", "似た項目がある（同じドメインと同じユーザー名）"),
    ("same", "同じ項目がある（同じホストと同じユーザー名）"),
    ("note", "セキュアノート"),
    ("other", "その他"),
]

TEMPLATE = r"""<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'">
<meta name="referrer" content="no-referrer">
<title>Bitwarden と Passwords.app の比較</title>
<style>
  :root { color-scheme: light dark; --line: #8884; --mute: #888; --warn: #c60; --ok: #2a7; }
  body { font: 14px/1.5 -apple-system, system-ui, sans-serif; margin: 0; padding: 16px 24px 96px; }
  h1 { font-size: 18px; margin: 0 0 4px; }
  .sub { color: var(--mute); margin-bottom: 12px; }
  .bar { position: sticky; top: 0; background: Canvas; padding: 8px 0; display: flex; gap: 8px; flex-wrap: wrap; align-items: center; border-bottom: 1px solid var(--line); z-index: 1; }
  .tab { border: 1px solid var(--line); background: none; color: inherit; padding: 4px 10px; border-radius: 14px; cursor: pointer; }
  .tab.on { background: Highlight; color: HighlightText; border-color: Highlight; }
  input[type=search] { flex: 1; min-width: 180px; padding: 4px 8px; }
  table { border-collapse: collapse; width: 100%; margin-top: 8px; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { font-weight: 600; font-size: 12px; color: var(--mute); }
  tr.diff td { background: #f904; }
  .m { color: var(--mute); font-size: 12px; }
  .tag { display: inline-block; font-size: 11px; padding: 0 6px; border-radius: 8px; border: 1px solid var(--line); margin-right: 4px; }
  .tag.warn { color: var(--warn); border-color: var(--warn); }
  .tag.ok { color: var(--ok); border-color: var(--ok); }
  .foot { position: fixed; left: 0; right: 0; bottom: 0; background: Canvas; border-top: 1px solid var(--line); padding: 10px 24px; display: flex; gap: 12px; align-items: center; }
  .foot button { padding: 6px 14px; }
  textarea { width: 100%; height: 80px; margin-top: 8px; display: none; }
</style>
</head>
<body>
<h1>Bitwarden と Passwords.app の比較</h1>
<div class="sub" id="sub"></div>
<div class="bar" id="tabs">
  <input type="search" id="q" placeholder="名前・ホスト・ユーザー名で絞り込む">
  <button class="tab" id="allon">表示中をすべて選ぶ</button>
  <button class="tab" id="alloff">表示中をすべて外す</button>
</div>
<table>
  <thead><tr><th></th><th>Bitwarden の項目</th><th>Passwords.app 側の候補</th></tr></thead>
  <tbody id="rows"></tbody>
</table>
<textarea id="out" readonly></textarea>
<div class="foot">
  <span id="count"></span>
  <button id="save">選択を保存（selection.json）</button>
  <button id="show">選択を文字で表示</button>
</div>
<script type="application/json" id="data">__DATA__</script>
<script>
const DATA = JSON.parse(document.getElementById('data').textContent);
const GROUPS = [
  ['only', 'Bitwarden にだけある'],
  ['similar', '似た項目がある'],
  ['same', '同じ項目がある'],
  ['note', 'セキュアノート'],
  ['other', 'その他'],
];
const differs = it => it.matches.some(m => !m.pw_same) || (it.totp && !it.matches.some(m => m.totp));
// Preselect entries that exist only in Bitwarden, and secure notes.
// Leave overlapping entries unselected.
const chosen = new Set(DATA.items.filter(it => it.group === 'only' || it.group === 'note').map(it => it.id));
let group = 'only';

const el = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v; else if (k.startsWith('on')) e[k] = v; else e.setAttribute(k, v);
  }
  for (const k of kids) if (k != null) e.append(k);
  return e;
};
const tag = (text, cls = '') => el('span', {class: 'tag ' + cls}, text);

document.getElementById('sub').textContent =
  `Passwords.app ${DATA.apple_count} 件 / Bitwarden ${DATA.items.length} 件。パスワードそのものは表示しません。`;

const tabs = document.getElementById('tabs');
const tabButtons = {};
for (const [g, label] of GROUPS) {
  const n = DATA.items.filter(it => it.group === g).length;
  if (!n) continue;
  const b = el('button', {class: 'tab', onclick: () => { group = g; render(); }}, `${label} (${n})`);
  tabButtons[g] = b;
  tabs.insertBefore(b, document.getElementById('q'));
}

function visible() {
  const q = document.getElementById('q').value.trim().toLowerCase();
  return DATA.items.filter(it => it.group === group).filter(it => !q ||
    [it.name, it.host, it.user, it.folder, ...it.matches.flatMap(m => [m.title, m.host, m.user])]
      .join(' ').toLowerCase().includes(q));
}

function render() {
  for (const [g, b] of Object.entries(tabButtons)) b.classList.toggle('on', g === group);
  const tbody = document.getElementById('rows');
  tbody.replaceChildren();
  const list = visible();
  if (group === 'same' || group === 'similar') list.sort((a, b) => differs(b) - differs(a));
  for (const it of list) {
    const cb = el('input', {type: 'checkbox'});
    cb.checked = chosen.has(it.id);
    cb.onchange = () => { cb.checked ? chosen.add(it.id) : chosen.delete(it.id); count(); };
    const left = el('td', {},
      el('div', {}, it.name || '(名前なし)'),
      el('div', {class: 'm'}, [it.host, it.user].filter(Boolean).join(' · ') || ' '),
      el('div', {}, it.folder ? tag('フォルダ: ' + it.folder) : null,
        it.totp ? tag('確認コードあり') : null, it.notes ? tag('メモあり') : null));
    const right = el('td', {});
    if (!it.matches.length) right.append(el('span', {class: 'm'}, '—'));
    for (const m of it.matches) {
      right.append(el('div', {},
        el('div', {}, m.title || '(名前なし)'),
        el('div', {class: 'm'}, [m.host, m.user].filter(Boolean).join(' · ')),
        el('div', {},
          m.pw_same ? tag('パスワード同じ', 'ok') : tag('パスワードが違う', 'warn'),
          it.totp && !m.totp ? tag('確認コードは Bitwarden だけ', 'warn') : null)));
    }
    const tr = el('tr', {class: differs(it) ? 'diff' : ''}, el('td', {}, cb), left, right);
    tbody.append(tr);
  }
  count();
}

function count() {
  document.getElementById('count').textContent = `${chosen.size} 件を選択中`;
}

function selectionJson() {
  return JSON.stringify({source: DATA.source, ids: [...chosen].sort((a, b) => a - b)});
}

document.getElementById('q').oninput = render;
document.getElementById('allon').onclick = () => { visible().forEach(it => chosen.add(it.id)); render(); };
document.getElementById('alloff').onclick = () => { visible().forEach(it => chosen.delete(it.id)); render(); };
document.getElementById('save').onclick = () => {
  const url = URL.createObjectURL(new Blob([selectionJson()], {type: 'application/json'}));
  const a = el('a', {href: url, download: 'selection.json'});
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};
document.getElementById('show').onclick = () => {
  const t = document.getElementById('out');
  t.value = selectionJson(); t.style.display = 'block'; t.select();
};
render();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.argv[1] not in ("report", "apply"):
        sys.exit(__doc__)
    {"report": report, "apply": apply}[sys.argv[1]](*sys.argv[2:])
