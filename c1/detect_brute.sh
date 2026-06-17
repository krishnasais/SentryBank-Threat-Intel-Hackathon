#!/bin/bash

LOGFILE="$1"
THRESHOLD=3

if [ -z "$LOGFILE" ]; then
 echo "ERROR: No log file specified."
 echo "Usage: $0 <logfile>"
 exit 1
fi

if [ ! -f "$LOGFILE" ]; then
 echo "ERROR: File not found: $LOGFILE"
 exit 1
fi

echo "=== SentryBank Threat Detector ==="
echo "Scanning: $LOGFILE"

EXTERNAL_FAILS=$(grep "status=FAIL" "$LOGFILE" | grep -v "src=10\." | grep -v "src=192\.168\." | awk '{print $5}' | sort | uniq -c | sort -rn)

if [ -z "$EXTERNAL_FAILS" ]; then
 echo "[CLEAN] No external failed logins detected."
else
 echo "[ALERT] External IPs with failed login attempts:"
 echo "$EXTERNAL_FAILS"

 while IFS= read -r line
 do
   COUNT=$(echo "$line" | awk '{print $1}')
   IP=$(echo "$line" | awk '{print $2}' | cut -d= -f2)

   if [ "$COUNT" -ge "$THRESHOLD" ]; then

      echo "[HIGH] IP $IP exceeded threshold with $COUNT failures"

      SUCCESS=$(grep "$IP" "$LOGFILE" | grep "status=SUCCESS" | wc -l)

      if [ "$SUCCESS" -gt 0 ]; then

         echo "[CRITICAL] IP $IP also has $SUCCESS successful actions"

         grep "$IP" "$LOGFILE" | grep "status=SUCCESS"

      else
         echo "[BLOCKED]"
      fi
   fi
 done <<< "$EXTERNAL_FAILS"
fi

echo "Scan complete"
