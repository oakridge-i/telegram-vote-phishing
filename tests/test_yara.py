"""Compile detection/yara/*.yar and run the rules on synthetic samples.

The samples are short hand-written strings that mimic the traits each rule
looks for (and legitimate Telegram look-alikes that must NOT match). They are
not parts of the phishing kit.

    pip install yara-python
    python tests/test_yara.py
"""
import sys
from pathlib import Path

import yara

RULES = sys.argv[1] if len(sys.argv) > 1 else str(
    Path(__file__).resolve().parent.parent / "detection" / "yara" / "telegram_vote_phishing.yar"
)
# libyara on Windows cannot open non-ASCII paths, so pass the source text
with open(RULES, encoding="utf-8") as fh:
    rules = yara.compile(source=fh.read())
print("compiled OK:", Path(RULES).name)

SAMPLES = {
    # name: (bytes, expected set of rule names)
    "bootstrap_positive": ("""<!doctype html><html><head><title>Telegram Web</title>
<script>(function(){var s=localStorage;if(s.getItem('sent')==='1'){location.href=s.getItem('redirect');return}
s.setItem('app_id','2040');s.setItem('app_hash','b18441a1ff607e10a989891a5462e627');
s.setItem('hostname','x');s.setItem('mtproxy','{}');s.setItem('redirect','https://example.org');
location.reload();})();</script></head></html>""", {"TG_Vote_Phish_Bootstrap"}),

    "upstream_webk_index_negative": ("""<!doctype html><html><head><title>Telegram Web</title>
<script>localStorage.getItem('k_build');</script></head><body></body></html>""", set()),

    "worker_positive": ("""var a=['vote-yours.click','apiws','pluto','venus'];
function constructTelegramWebSocketUrl(dc,c){return 'wss://'+a[2]+'.'+a[0]+'/'+a[1]}""", {"TG_Vote_Phish_Patched_Worker"}),

    "upstream_worker_negative": ("""function constructTelegramWebSocketUrl(dcId,connectionType){
var subdomain=['pluto','venus','aurora','vesta','flora'][dcId-1];
return 'wss://'+subdomain+'.web.telegram.org/apiws'}""", set()),

    "landing_positive_6char": ("""<p>Голосование</p><a onclick="location.href='/labdiagnost/aB3dE6'">Войти через Telegram</a>""", {"TG_Vote_Phish_Landing"}),

    "landing_positive": ("""<html><head><meta charset="utf-8"><title>Голосование</title></head>
<body><h1>Лучший педагог 2026</h1><button onclick="location.href='/pedagogsaratov/dzBPF65'">Войти через Telegram</button></body></html>""", {"TG_Vote_Phish_Landing"}),

    "legit_tg_login_widget_negative": ("""<html><head><meta charset="utf-8"></head><body><p>Голосование за проект</p>
<script async src="https://telegram.org/js/telegram-widget.js" data-telegram-login="bot"></script>
<span>Войти через Telegram</span></body></html>""", set()),
}

fail = 0
for name, (text, expected) in SAMPLES.items():
    got = {m.rule for m in rules.match(data=text.encode("utf-8"))}
    ok = got == expected
    fail += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name:32} got={sorted(got)} expected={sorted(expected)}")
sys.exit(1 if fail else 0)
