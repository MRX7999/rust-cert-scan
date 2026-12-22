# A single consumer for both testssl.sh layouts. Compare actual values, not
# indentation, banner text, or the elapsed time of a particular invocation.
def selected:
  select(.id == "cert_serialNumber" or
         .id == "cert_fingerprintSHA1" or
         .id == "cert_fingerprintSHA256");

if type == "array" then
  [.[] | selected | {id, ip, port, severity, finding}]
else
  [.scanResult[] as $t
   | $t.serverDefaults[] | selected
   | {id, ip: ($t.targetHost + "/" + $t.ip), port: $t.port, severity, finding}]
end
| if length > 0 then . else error("no certificate identifiers") end
