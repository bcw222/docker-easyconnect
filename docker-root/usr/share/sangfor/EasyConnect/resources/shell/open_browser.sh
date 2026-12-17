#!/bin/bash
printf '%s\n' "$2" >> /root/open-urls
([ -n "$URLWIN" ] && xmessage -buttons Copy:0,Close:1 "$2" && ( printf %s "$2" | xclip -i -selection clipboard )
)&
[ -x /usr/local/bin/auto-login-sdu.py ] && [ -n "$EC_USER" ] && [ -n "$EC_PASS" ] && \
	/opt/auto-login/venv/bin/python /usr/local/bin/auto-login-sdu.py "$2" > /root/auto-login.log 2>&1 &
