package lifecycle

import "strings"

// guestRuntimeDirsScript prepares volatile paths that SysV/apache helpers need
// inside FileVPS guests (tmpfs /run is empty on each boot).
func guestRuntimeDirsScript() string {
	return strings.TrimSpace(`
mkdir -p /run/lock /run/sshd /run/nginx /run/modsecurity /run/redis /run/mysqld /run/php /var/log/nginx /var/log/apache2 /var/log/mysql /var/cache/nginx
chmod 1777 /run/lock
chown www-data:www-data /run/modsecurity 2>/dev/null || true
`)
}

// serviceCatalogStartUnits lists SysV/service names that should be running after
// a successful CloFix Library install for this catalog ID.
func serviceCatalogStartUnits(serviceID string) []string {
	units, ok := map[string][]string{
		"nginx":         {"nginx"},
		"apache":        {"apache2"},
		"mysql":         {"mysql"},
		"mariadb":       {"mariadb"},
		"postgresql":    {"postgresql"},
		"redis":         {"redis-server"},
		"php":           {}, // php*-fpm started via glob
		"haproxy":       {"haproxy"},
		"memcached":     {"memcached"},
		"supervisor":    {"supervisor"},
		"tomcat":        {"tomcat10"},
		"wildfly":       {"wildfly"},
		"wordpress":     {"mariadb", "apache2"},
		"joomla":        {"mariadb", "apache2"},
		"owasp-waf":     {"nginx"},
		"docker":        {"docker"},
		"fail2ban":      {"fail2ban"},
		"clamav":        {"clamav-daemon"},
		"netdata":       {"netdata"},
		"node-exporter": {"prometheus-node-exporter"},
		"collectd":      {"collectd"},
		"rabbitmq":      {"rabbitmq-server"},
		"caddy":         {"caddy"},
		"varnish":       {"varnish"},
		"squid":         {"squid"},
		"openvpn":       {"openvpn"},
	}[serviceID]
	if !ok {
		return nil
	}
	return units
}

func serviceCatalogNeedsPHPFPM(serviceID string) bool {
	switch serviceID {
	case "php", "wordpress", "joomla":
		return true
	default:
		return false
	}
}

func serviceCatalogNeedsApacheMods(serviceID string) bool {
	switch serviceID {
	case "apache", "wordpress", "joomla", "php":
		return true
	default:
		return false
	}
}

// apacheAutoTuneScript sizes mpm_prefork to the guest's RAM/CPU. Ubuntu's default
// MaxRequestWorkers 150 (~18MB per PHP child) swaps a 512MB guest to a standstill.
func apacheAutoTuneScript() string {
	return `
if [ -d /etc/apache2/mods-available ]; then
  mem_mb=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 512)
  cpus=$(nproc 2>/dev/null || echo 1)
  workers=$(( (mem_mb - 160) / 35 ))
  [ "$workers" -lt 4 ] && workers=4
  cap=$(( cpus * 16 ))
  [ "$workers" -gt "$cap" ] && workers=$cap
  [ "$workers" -gt 150 ] && workers=150
  spare=$(( workers / 4 )); [ "$spare" -lt 1 ] && spare=1
  cat >/etc/apache2/conf-available/clofix-mpm-tune.conf <<EOF
<IfModule mpm_prefork_module>
  StartServers ${spare}
  MinSpareServers ${spare}
  MaxSpareServers $(( spare * 2 ))
  ServerLimit ${workers}
  MaxRequestWorkers ${workers}
  MaxConnectionsPerChild 1000
</IfModule>
KeepAliveTimeout 2
Timeout 60
EOF
  command -v a2enconf >/dev/null 2>&1 && a2enconf clofix-mpm-tune >/dev/null 2>&1 || true
fi
`
}

// memoryAutoTuneScript sizes MariaDB/MySQL and PHP opcache to the guest RAM.
// Distro defaults (128MB buffer pool + 128MB key buffer + 128MB opcache) target
// dedicated servers and alone exceed half of a 512MB VPS. Dynamic MariaDB
// variables are applied live so no database restart is needed.
func memoryAutoTuneScript() string {
	return `
mem_mb=$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 512)
if [ "$mem_mb" -le 2048 ]; then pool=$(( mem_mb / 16 )); else pool=$(( mem_mb / 4 )); fi
[ "$pool" -lt 16 ] && pool=16
if [ "$mem_mb" -le 1024 ]; then maxconn=40; opc=48; else maxconn=151; opc=128; fi
for d in /etc/mysql/mariadb.conf.d /etc/mysql/mysql.conf.d; do
  [ -d "$d" ] || continue
  cat >"$d/99-clofix-tune.cnf" <<EOF
[mysqld]
innodb_buffer_pool_size = ${pool}M
innodb_log_buffer_size = 4M
key_buffer_size = 8M
max_connections = ${maxconn}
performance_schema = OFF
table_open_cache = 400
table_definition_cache = 400
thread_cache_size = 8
tmp_table_size = 16M
max_heap_table_size = 16M
EOF
done
if command -v mysql >/dev/null 2>&1 && mysql --protocol=socket -uroot -e 'SELECT 1' >/dev/null 2>&1; then
  mysql --protocol=socket -uroot -e "SET GLOBAL innodb_buffer_pool_size=${pool}*1048576; SET GLOBAL key_buffer_size=8388608; SET GLOBAL max_connections=${maxconn}; SET GLOBAL table_open_cache=400; SET GLOBAL thread_cache_size=8" >/dev/null 2>&1 || true
fi
for d in /etc/php/*/apache2/conf.d /etc/php/*/fpm/conf.d /etc/php/*/cli/conf.d; do
  [ -d "$d" ] || continue
  cat >"$d/99-clofix-tune.ini" <<EOF
opcache.memory_consumption=${opc}
opcache.interned_strings_buffer=8
opcache.max_accelerated_files=4000
opcache.revalidate_freq=60
realpath_cache_size=4096k
realpath_cache_ttl=600
EOF
done
`
}

// serviceCatalogActivateScript runs after packages are installed: enable web
// modules/configs and start the dependent daemons so the app is up.
func serviceCatalogActivateScript(serviceID string) string {
	var b strings.Builder
	b.WriteString("set -eu\n")
	b.WriteString(guestRuntimeDirsScript())
	b.WriteByte('\n')

	if serviceCatalogNeedsApacheMods(serviceID) {
		b.WriteString(`
if command -v a2enmod >/dev/null 2>&1; then
  a2enmod rewrite headers alias 2>/dev/null || true
  for m in /etc/apache2/mods-available/php*.load; do
    [ -f "$m" ] || continue
    a2enmod "$(basename "$m" .load)" 2>/dev/null || true
  done
fi
`)
		b.WriteString(apacheAutoTuneScript())
	}
	b.WriteString(memoryAutoTuneScript())

	switch serviceID {
	case "wordpress":
		b.WriteString(`
if [ -d /usr/share/wordpress ]; then
  mkdir -p /var/lib/wordpress/wp-content /etc/wordpress
  chown -R www-data:www-data /var/lib/wordpress /usr/share/wordpress 2>/dev/null || true
  cat >/etc/apache2/conf-available/wordpress-clofix.conf <<'EOF'
Alias /wordpress /usr/share/wordpress
Alias /wp-content /var/lib/wordpress/wp-content
<Directory /usr/share/wordpress>
  Options FollowSymLinks
  AllowOverride Limit Options FileInfo
  DirectoryIndex index.php
  Require all granted
</Directory>
<Directory /var/lib/wordpress/wp-content>
  Options FollowSymLinks
  Require all granted
</Directory>
EOF
  if command -v a2enconf >/dev/null 2>&1; then
    a2enconf wordpress-clofix 2>/dev/null || true
  fi
  # Debian/Ubuntu WordPress loads /etc/wordpress/config-*.php (fallback: config-default.php).
  if [ ! -f /etc/wordpress/config-default.php ]; then
    dbpass=$(openssl rand -hex 12 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
    timeout 30 service mariadb start >/dev/null 2>&1 || true
    mysql --protocol=socket -uroot <<SQL || true
CREATE DATABASE IF NOT EXISTS wordpress CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'wordpress'@'localhost' IDENTIFIED BY '${dbpass}';
ALTER USER 'wordpress'@'localhost' IDENTIFIED BY '${dbpass}';
GRANT ALL PRIVILEGES ON wordpress.* TO 'wordpress'@'localhost';
FLUSH PRIVILEGES;
SQL
    umask 027
    cat >/etc/wordpress/config-default.php <<EOF
<?php
define('DB_NAME', 'wordpress');
define('DB_USER', 'wordpress');
define('DB_PASSWORD', '${dbpass}');
define('DB_HOST', 'localhost');
define('DB_CHARSET', 'utf8mb4');
define('DB_COLLATE', '');
define('WP_CONTENT_DIR', '/var/lib/wordpress/wp-content');
\$table_prefix = 'wp_';
define('AUTH_KEY', '$(openssl rand -hex 24)');
define('SECURE_AUTH_KEY', '$(openssl rand -hex 24)');
define('LOGGED_IN_KEY', '$(openssl rand -hex 24)');
define('NONCE_KEY', '$(openssl rand -hex 24)');
define('AUTH_SALT', '$(openssl rand -hex 24)');
define('SECURE_AUTH_SALT', '$(openssl rand -hex 24)');
define('LOGGED_IN_SALT', '$(openssl rand -hex 24)');
define('NONCE_SALT', '$(openssl rand -hex 24)');
EOF
    chown root:www-data /etc/wordpress/config-default.php
    chmod 640 /etc/wordpress/config-default.php
    printf 'database=wordpress\nuser=wordpress\npassword=%s\nurl_path=/wordpress/\n' "$dbpass" >/root/clofix-wordpress-db.txt
    chmod 600 /root/clofix-wordpress-db.txt
  fi
  # Site URL follows the visited name (localhost:PORT or a CloFix DNS name, http or https).
  # Only known hosts are accepted so a forged Host header cannot rewrite links.
  cat >/etc/wordpress/clofix-urls.php <<'EOF'
<?php
if (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower($_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https') {
    $_SERVER['HTTPS'] = 'on';
}
if (!defined('WP_HOME') && !empty($_SERVER['HTTP_HOST'])) {
    $clofix_host = strtolower($_SERVER['HTTP_HOST']);
    if (preg_match('/^(localhost|127\.0\.0\.1|([a-z0-9-]+\.)+clofix\.internal)(:[0-9]{1,5})?$/', $clofix_host)) {
        $clofix_scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
        define('WP_HOME', $clofix_scheme . '://' . $clofix_host . '/wordpress');
        define('WP_SITEURL', WP_HOME);
    }
}
EOF
  chmod 644 /etc/wordpress/clofix-urls.php
  if [ -f /etc/wordpress/config-default.php ] && ! grep -q clofix-urls.php /etc/wordpress/config-default.php; then
    printf "\nrequire_once('/etc/wordpress/clofix-urls.php');\n" >>/etc/wordpress/config-default.php
  fi
fi
`)
	case "joomla":
		b.WriteString(`
if [ -d /var/www/html/joomla ]; then
  chown -R www-data:www-data /var/www/html/joomla 2>/dev/null || true
fi
`)
	case "redis":
		b.WriteString(`
if [ -f /etc/redis/redis.conf ]; then
  sed -i 's/^daemonize .*/daemonize yes/' /etc/redis/redis.conf
  grep -q '^daemonize yes' /etc/redis/redis.conf || echo 'daemonize yes' >> /etc/redis/redis.conf
fi
`)
	case "nginx", "owasp-waf":
		b.WriteString(`
if command -v nginx >/dev/null 2>&1; then
  nginx -t 2>/dev/null || true
fi
`)
	}

	units := serviceCatalogStartUnits(serviceID)
	if len(units) > 0 || serviceCatalogNeedsPHPFPM(serviceID) {
		// Prefer start / graceful over restart: SysV restart can block forever in these guests.
		b.WriteString("\n")
		b.WriteString(`
start_unit() {
  name="$1"
  if [ -x "/etc/init.d/$name" ] || command -v "$name" >/dev/null 2>&1; then
    if service "$name" status >/dev/null 2>&1; then
      timeout 20 service "$name" reload >/dev/null 2>&1 || true
      return 0
    fi
    timeout 30 service "$name" start >/dev/null 2>&1 || true
  fi
}
`)
		for _, unit := range units {
			b.WriteString("start_unit " + unit + "\n")
		}
		if serviceCatalogNeedsPHPFPM(serviceID) {
			b.WriteString(`
for f in /etc/init.d/php*-fpm; do
  [ -x "$f" ] || continue
  start_unit "$(basename "$f")"
done
`)
		}
		switch serviceID {
		case "wordpress", "joomla", "apache", "php":
			b.WriteString(`
if command -v apache2ctl >/dev/null 2>&1; then
  apache2ctl configtest >/dev/null 2>&1 || true
  if service apache2 status >/dev/null 2>&1; then
    timeout 20 apache2ctl graceful >/dev/null 2>&1 || timeout 20 service apache2 reload >/dev/null 2>&1 || true
  else
    timeout 30 service apache2 start >/dev/null 2>&1 || true
  fi
fi
`)
		case "nginx", "owasp-waf":
			b.WriteString(`
if command -v nginx >/dev/null 2>&1; then
  nginx -t >/dev/null 2>&1 || true
  if service nginx status >/dev/null 2>&1; then
    timeout 20 service nginx reload >/dev/null 2>&1 || true
  else
    timeout 30 service nginx start >/dev/null 2>&1 || true
  fi
fi
`)
		}
	}

	script := b.String()
	if strings.TrimSpace(script) == "set -eu" {
		return ""
	}
	return script
}
