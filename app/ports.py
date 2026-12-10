"""De poorten waarop Gate van buiten de container te bereiken is. Standaard 80 en 443.

Wie Gate eerst naast een andere reverse proxy test, zet bijvoorbeeld 8081 en 8444 en stelt
GATE_HTTP_PORT en GATE_HTTPS_PORT in op dezelfde waarden. Gate gebruikt ze voor tunnelroutes en controles.
"""
import os

HTTP = int(os.environ.get("GATE_HTTP_PORT", 80))
HTTPS = int(os.environ.get("GATE_HTTPS_PORT", 443))
KNOWN = {80, 443, HTTP, HTTPS}
