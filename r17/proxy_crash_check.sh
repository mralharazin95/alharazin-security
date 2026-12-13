#!/usr/bin/env bash
# Exit 95 if a log contains a socketserver-caught exception ("Exception occurred during processing of request") and, anywhere after the first
# such header, a traceback frame in egress_proxy.py itself. Concurrent handler threads interleave their dashed framing lines, so blocks are
# not paired (independent review, maturity rounds 1-3); the rule errs towards an alarm. A test name or a file such as fake_egress_proxy.py
# never matches: the line must be a traceback frame of exactly egress_proxy.py.
log="$1"
awk '
  /Exception occurred during processing of request/ { seen=1; next }
  seen && /^  File "([^"]*\/)?egress_proxy\.py", line [0-9]+/ { found=1 }
  END { exit found ? 95 : 0 }
' "$log"
