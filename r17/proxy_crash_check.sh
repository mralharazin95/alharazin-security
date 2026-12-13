#!/usr/bin/env bash
# Exit 95 if a log contains a socketserver-caught exception whose TRACEBACK has a frame in r17/egress_proxy.py. Only the traceback block that
# follows "Exception occurred during processing of request" is inspected (lines up to the dashed terminator or the first unindented
# non-traceback line), so a later test name containing "egress_proxy" cannot cause a false alarm (independent review, maturity round).
log="$1"
awk '
  /Exception occurred during processing of request/ { inblk=1; next }
  inblk && /^-{20,}/ { inblk=0; next }
  inblk && /^  File ".*egress_proxy\.py", line [0-9]+/ { found=1 }
  inblk && !/^(Traceback|  |[A-Za-z_.]+(Error|Exception)[:]?|-)/ { inblk=0 }
  END { exit found ? 95 : 0 }
' "$log"
