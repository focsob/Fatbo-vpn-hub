# Oracle relay deploy (Fatbo-vpn-hub device sharing)
1. Oracle Always Free VM (Singapore, A1.Flex 2OCPU/12GB, Ubuntu 24.04), open ports 80,443,3478/udp,8443.
2. Point a domain/subdomain A record to VM public IP, set DOMAIN in .env (copy .env.example).
3. Run: sudo bash install.sh
Headscale (registration) + embedded DERP relay run via docker compose. Sharing in APK stays disabled until endpoint is set in settings and user consents.
