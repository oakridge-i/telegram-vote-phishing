/*
   Telegram "vote for a teacher" phishing kit (vote-*.click), 2026-12
   Author: oakridge-i
   License: CC BY 4.0

   Written from static analysis of the files the campaign served on
   2026-12-05. Compiles with YARA 4.5.4 and passes the synthetic
   positive/negative cases in tests/test_yara.py. Not yet tested against
   a large corpus of real samples: expect to tune.
   Scan HTML / JS as served (or from a proxy / urlscan download).
*/

rule TG_Vote_Phish_Bootstrap
{
    meta:
        description = "Inline bootstrap of the fake Telegram Web page: seeds localStorage with Telegram Desktop credentials and an MTProxy, then reloads"
        author = "oakridge-i"
        date = "2026-12-05"
        reference = "https://github.com/oakridge-i/telegram-vote-phishing"
        severity = "high"

    strings:
        $title    = "<title>Telegram Web</title>" ascii nocase
        $app_hash = "b18441a1ff607e10a989891a5462e627" ascii
        $ls       = "localStorage" ascii
        $mtproxy  = "mtproxy" ascii
        $redirect = "redirect" ascii
        $reload   = "location.reload" ascii
        $sent     = "sent" ascii

    /* The official client is not expected to seed app_hash + mtproxy inline */
    condition:
        filesize < 2MB and
        $title and $app_hash and $ls and $mtproxy and $reload and
        ($redirect or $sent)
}

rule TG_Vote_Phish_Patched_Worker
{
    meta:
        description = "Patched Telegram Web K worker that falls back to attacker WebSocket relays (/apiws)"
        author = "oakridge-i"
        date = "2026-12-05"
        reference = "https://github.com/oakridge-i/telegram-vote-phishing"
        severity = "high"

    /*
       pluto/venus/aurora/vesta/flora and /apiws are Telegram's OWN names
       (e.g. venus.web.telegram.org/apiws), so upstream Web K contains them
       too. The rule therefore requires the campaign domain in the bundle.
    */
    strings:
        $ws_fn   = "constructTelegramWebSocketUrl" ascii
        $apiws   = "apiws" ascii
        $domain  = /vote-[a-z]{2,6}\.click/ ascii
        $alt1    = "netgo.us" ascii
        $alt2    = "aidetvous.com" ascii

    condition:
        filesize < 10MB and
        $ws_fn and $apiws and any of ($domain, $alt*)
}

rule TG_Vote_Phish_Landing
{
    meta:
        description = "Fake award-vote landing page with a 'log in via Telegram' modal leading to /<slug>/<short token>"
        author = "oakridge-i"
        date = "2026-12-05"
        reference = "https://github.com/oakridge-i/telegram-vote-phishing"
        severity = "medium"

    /* Cyrillic strings are matched as UTF-8 bytes, as served */
    strings:
        $vote_ru  = "Голосование"
        $tg_login = "Войти через Telegram"
        $best     = "Лучш"
        $jump     = /location\.href\s*=\s*['"]\/[a-z]{4,30}\/[A-Za-z0-9]{6,8}['"]/ ascii

    condition:
        filesize < 1MB and
        $tg_login and $jump and ($vote_ru or $best)
}
