# Trigger first-login appliance security setup on interactive TTY logins (local console or SSH)
case "$-" in
    *i*)
        if [ -t 0 ] && [ -t 1 ] && [ ! -f /etc/appliance/initialized ] && [ -x /usr/local/sbin/appliance-init ]; then
            if [ "$(id -u)" -eq 0 ]; then
                /usr/local/sbin/appliance-init || true
            elif command -v sudo >/dev/null 2>&1; then
                sudo /usr/local/sbin/appliance-init || true
            fi
        fi
        ;;
esac
