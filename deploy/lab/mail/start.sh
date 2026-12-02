#!/bin/sh
dovecot -F &
exec postfix start-fg
