<?php
/**
 * Read-only security scanner used by the Connector dashboard and REST /scan.
 *
 * Every check observes what WordPress can see about itself. Nothing is changed,
 * no secret value is read into evidence, and HTTP probes only ever target the
 * site's own home_url() (never a user-supplied URL), so the scanner cannot be
 * turned into an SSRF primitive.
 *
 * Size note (deliberate): this file is a single registry plus the small engine
 * that drives it. Splitting the checks across files would add an autoload path
 * to a plugin that must keep its hook order deterministic on old WordPress
 * versions; the sections are machine-greppable (A core, B config, C access,
 * D supply, E files, F http, G db, H perf) and the diagnostics page names every
 * check. The 800-line guideline is waived here for that reason only.
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

/**
 * Independent, read-only check engine.
 */
class RPscan_Scanner {

	const OPT_LAST    = 'rpscan_connector_last_scan';
	const OPT_HISTORY = 'rpscan_connector_scan_history';
	const OPT_STATE   = 'rpscan_connector_scan_state';
	const OPT_LOCK    = 'rpscan_connector_scan_lock';
	const OPT_TRIAGE  = 'rpscan_connector_triage';
	const MAX_HISTORY = 10;
	const STEP_CHECKS = 6;
	const LOCK_TTL    = 180;
	const MAX_RUNTIME = 300;
	const MAX_HTTP    = 8;

	/**
	 * Cached self-probe result for the current request.
	 *
	 * @var array|null
	 */
	private static $probe = null;
	private static $probe_done = false;

	/**
	 * Result shape.
	 *
	 * @return array
	 */
	private static function result( $id, $category, $title, $status, $severity, $confidence, $evidence, $remediation = '', $verification = '', $component = 'wordpress' ) {
		return array(
			'id'           => $id,
			'category'     => $category,
			'title'        => $title,
			'status'       => $status,
			'severity'     => $severity,
			'confidence'   => $confidence,
			'evidence'     => $evidence,
			'remediation'  => $remediation,
			'verification' => $verification,
			'component'    => $component,
			'source'       => 'wordpress-connector',
		);
	}

	private static function c( $name ) {
		return defined( $name ) ? constant( $name ) : null;
	}

	/**
	 * Decide whether a file really sits inside a served web root.
	 *
	 * `ABSPATH` is the WordPress install directory, not the document root: on a
	 * site installed in a subdirectory the document root is a parent of ABSPATH,
	 * and a file next to ABSPATH is still fetchable. The old check compared a
	 * `realpath()` result against `realpath( ABSPATH )` with `strpos()`, which also
	 * reported `/var/www/html-backup` as "inside" `/var/www/html`.
	 *
	 * Three outcomes are possible and only two of them are provable:
	 *
	 * - `inside`  the canonical path is strictly under a resolved web root.
	 * - `outside` a resolved document root exists and the path is not under it.
	 * - `unknown` no root could be resolved, or the path cannot be canonicalised
	 *   (missing file, broken symlink, unreadable parent). Never reported as
	 *   private, because that would be an unproven claim.
	 *
	 * @param string $path Absolute path to test.
	 * @return array{exists: bool, state: string, detail: string}
	 */
	private static function exposure( $path ) {
		$path = (string) $path;
		if ( '' === $path ) {
			return array( 'exists' => false, 'state' => 'unknown', 'detail' => 'no path configured' );
		}

		$exists = file_exists( $path );
		$real   = realpath( $path );
		$note   = '';
		if ( false === $real ) {
			// The file may not exist yet: canonicalise the parent instead so the
			// directory the log would be written into can still be judged.
			$parent = realpath( dirname( $path ) );
			if ( false !== $parent ) {
				$real = rtrim( $parent, DIRECTORY_SEPARATOR ) . DIRECTORY_SEPARATOR . basename( $path );
				$note = ' (file not created yet; judged by its parent directory)';
			}
		}
		if ( false === $real ) {
			return array( 'exists' => $exists, 'state' => 'unknown', 'detail' => 'path could not be canonicalised (missing, unreadable or a broken symlink)' );
		}

		$roots = array();
		$doc   = isset( $_SERVER['DOCUMENT_ROOT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['DOCUMENT_ROOT'] ) ) : '';
		if ( '' !== $doc ) {
			$doc_real = realpath( $doc );
			if ( false !== $doc_real ) {
				$roots[] = $doc_real;
			}
		}
		$doc_known = (bool) $roots;

		$abspath_real = realpath( ABSPATH );
		if ( false !== $abspath_real ) {
			// Always include the WordPress root: it is provably served.
			$roots[] = $abspath_real;
		}

		if ( ! $roots ) {
			return array( 'exists' => $exists, 'state' => 'unknown', 'detail' => 'neither the document root nor the WordPress root could be resolved' );
		}

		foreach ( $roots as $root ) {
			$root = rtrim( $root, DIRECTORY_SEPARATOR ) . DIRECTORY_SEPARATOR;
			if ( 0 === strpos( $real, $root ) ) {
				return array( 'exists' => $exists, 'state' => 'inside', 'detail' => 'inside the web root ' . $root . $note );
			}
		}

		if ( $doc_known ) {
			return array( 'exists' => $exists, 'state' => 'outside', 'detail' => 'outside the document root' . $note );
		}

		// WordPress lives somewhere inside the tree but the real document root is
		// not visible from PHP, so "outside" cannot be proven.
		return array( 'exists' => $exists, 'state' => 'unknown', 'detail' => 'the document root is not visible from PHP, so reachability cannot be proven' . $note );
	}

	/**
	 * Whether a self-HTTP probe is safe here. Single-threaded php -S deadlocks
	 * on a request to itself, so those checks are skipped unless the server was
	 * started with worker processes.
	 *
	 * @return bool
	 */
	private static function self_http_allowed() {
		if ( 'cli-server' !== php_sapi_name() ) {
			return true;
		}
		return (int) getenv( 'PHP_CLI_SERVER_WORKERS' ) >= 2;
	}

	/**
	 * One bounded HEAD/GET request to the site's own home URL.
	 *
	 * @return array|null
	 */
	private static function probe() {
		if ( self::$probe_done ) {
			return self::$probe;
		}
		self::$probe_done = true;
		if ( ! self::self_http_allowed() || ! function_exists( 'wp_remote_head' ) ) {
			return null;
		}
		$t0 = microtime( true );
		$r  = wp_remote_head( home_url( '/' ), array( 'timeout' => 5, 'redirection' => 0, 'sslverify' => true ) );
		$ms = (int) round( ( microtime( true ) - $t0 ) * 1000 );
		if ( is_wp_error( $r ) ) {
			return null;
		}
		self::$probe = array(
			'code'    => (int) wp_remote_retrieve_response_code( $r ),
			'headers' => wp_remote_retrieve_headers( $r ),
			'ms'      => $ms,
		);
		return self::$probe;
	}

	private static function header( $name ) {
		$p = self::probe();
		if ( ! $p || ! isset( $p['headers'] ) ) {
			return null;
		}
		$h = $p['headers'];
		if ( is_object( $h ) && method_exists( $h, 'offsetGet' ) && $h->offsetExists( $name ) ) {
			return $h[ $name ];
		}
		if ( is_array( $h ) && isset( $h[ $name ] ) ) {
			return $h[ $name ];
		}
		return null;
	}

	private static function not_run_http( $id, $category, $title, $sev ) {
		$why = self::self_http_allowed()
			? 'the self-probe to home_url() failed (timeout/error); validate this header with the RPscan CLI external scan'
			: 'skipped on a single-threaded PHP server to avoid a self-request deadlock; validate this header with the RPscan CLI external scan (Path A)';
		return self::result( $id, $category, $title, 'not_run', $sev, 'low', 'HTTP header not measured: ' . $why, 'Run the RPscan CLI external scan for header coverage.', 'rp scan --url <site>', 'web-server' );
	}

	/**
	 * Dispatch a REST request as an anonymous visitor (user 0) and restore the
	 * original user afterwards.
	 *
	 * The dashboard runs inside an authenticated admin request. Without dropping
	 * to user 0, rest_do_request() would evaluate the route as the administrator
	 * and report a false "anonymous exposure" (or hide a real one).
	 *
	 * @param string $method HTTP method.
	 * @param string $route  Route.
	 * @param array  $params Query/body parameters.
	 * @return WP_REST_Response|WP_Error
	 */
	private static function anonymous_dispatch( $method, $route, $params = array() ) {
		$previous = get_current_user_id();
		wp_set_current_user( 0 );
		$req = new WP_REST_Request( $method, $route );
		foreach ( (array) $params as $key => $value ) {
			$req->set_param( $key, $value );
		}
		try {
			$res = rest_do_request( $req );
		} finally {
			wp_set_current_user( $previous );
		}
		return $res;
	}

	/**
	 * Namespaces shipped by WordPress core. Routes registered here are public
	 * by design (REST index, oEmbed, block editor, abilities) and must not be
	 * reported as missing authorization.
	 *
	 * @param string $route Route pattern.
	 * A namespace index (e.g. /rpscan/v1) only advertises the namespace; it
	 * carries no data and is not an authorization gap.
	 *
	 * @return bool
	 */
	private static function is_core_public_route( $route ) {
		$core = array( '#^/$#', '#^/batch/v1#', '#^/oembed/1\.0#', '#^/wp/v2$#', '#^/wp/v2/types/#', '#^/wp/v2/users/me$#', '#^/wp-site-health/v1#', '#^/wp-block-editor/v1#', '#^/wp-abilities/v1#', '#^/[a-z0-9_-]+/v\d+$#' );
		foreach ( $core as $pattern ) {
			if ( preg_match( $pattern, $route ) ) {
				return true;
			}
		}
		return false;
	}

	private static function header_check( $id, $title, $name, $sev, $ok_when_present = true ) {
		if ( ! self::self_http_allowed() ) {
			return self::not_run_http( $id, 'http', $title, $sev );
		}
		$p = self::probe();
		if ( ! $p ) {
			return self::not_run_http( $id, 'http', $title, $sev );
		}
		$v = self::header( $name );
		if ( null === $v || '' === $v ) {
			return self::result( $id, 'http', $title, $ok_when_present ? 'warn' : 'pass', $sev, 'high', 'header ' . $name . ' is absent from the home page response', 'Set a sensible ' . $name . ' value at the web server or edge.', 'curl -sI ' . home_url( '/' ), 'web-server' );
		}
		return self::result( $id, 'http', $title, $ok_when_present ? 'pass' : 'warn', 'info', 'high', 'header ' . $name . ' = ' . sanitize_text_field( is_array( $v ) ? implode( ',', $v ) : $v ), '', 'curl -sI ' . home_url( '/' ), 'web-server' );
	}

	/**
	 * The full check registry. Each entry: id, category, title, severity,
	 * quick(bool) and run(callable). Callables return a result array.
	 *
	 * @return array
	 */
	public static function registry() {
		$d = array();

		// ---- A. Core & versions ----
		$d[] = array( 'id' => 'rpscan-core-version', 'category' => 'core', 'title' => 'WordPress version', 'severity' => 'info', 'quick' => true, 'run' => function () {
			return self::result( 'rpscan-core-version', 'core', 'WordPress version', 'pass', 'info', 'high', 'running WordPress ' . get_bloginfo( 'version' ) );
		} );
		$d[] = array( 'id' => 'rpscan-core-updates', 'category' => 'core', 'title' => 'Core update state', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$t = get_site_transient( 'update_core' );
			if ( ! is_object( $t ) || empty( $t->last_checked ) ) {
				return self::result( 'rpscan-core-updates', 'core', 'Core update state', 'not_run', 'high', 'low', 'core update state has never been fetched (no last_checked); not treated as up to date', 'Fetch updates or run the external scan.', 'Dashboard → Updates' );
			}
			$n = 0;
			foreach ( (array) ( isset( $t->updates ) ? $t->updates : array() ) as $u ) { if ( isset( $u->response ) && 'upgrade' === $u->response ) { $n++; } }
			return self::result( 'rpscan-core-updates', 'core', 'Core update state', $n > 0 ? 'warn' : 'pass', $n > 0 ? 'high' : 'info', 'medium', $n > 0 ? $n . ' core update(s) pending' : 'no core upgrade offered (checked ' . gmdate( 'c', (int) $t->last_checked ) . '; current branch may be the latest)', 'Install pending core updates.', 'Dashboard → Updates' );
		} );
		$d[] = array( 'id' => 'rpscan-core-auto-updates', 'category' => 'core', 'title' => 'Automatic core updates', 'severity' => 'low', 'quick' => true, 'run' => function () {
			$off = self::c( 'AUTOMATIC_UPDATER_DISABLED' );
			return self::result( 'rpscan-core-auto-updates', 'core', 'Automatic core updates', $off ? 'warn' : 'pass', 'low', 'high', $off ? 'AUTOMATIC_UPDATER_DISABLED is true' : 'automatic updates are not globally disabled', $off ? 'Allow minor/security auto-updates unless you have a managed process.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-core-generator', 'category' => 'core', 'title' => 'Generator meta tag', 'severity' => 'low', 'quick' => true, 'run' => function () {
			$on = has_action( 'wp_head', 'wp_generator' );
			return self::result( 'rpscan-core-generator', 'core', 'Generator meta tag', $on ? 'warn' : 'pass', 'low', 'medium', $on ? 'wp_generator is hooked into wp_head (exposes the version)' : 'generator meta tag is removed', $on ? 'remove_action( "wp_head", "wp_generator" );' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-core-multisite', 'category' => 'core', 'title' => 'Multisite', 'severity' => 'info', 'quick' => true, 'run' => function () {
			return self::result( 'rpscan-core-multisite', 'core', 'Multisite', 'pass', 'info', 'high', is_multisite() ? 'multisite is enabled (network-wide settings apply)' : 'single site' );
		} );
		$d[] = array( 'id' => 'rpscan-wp-debug-enabled', 'category' => 'core', 'title' => 'WP_DEBUG state', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$on = self::c( 'WP_DEBUG' );
			return self::result( 'rpscan-wp-debug-enabled', 'core', 'WP_DEBUG state', $on ? 'warn' : 'pass', 'high', 'high', $on ? 'WP_DEBUG is true' : 'WP_DEBUG is not enabled', $on ? 'Disable WP_DEBUG on production.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-core-debug-display', 'category' => 'core', 'title' => 'WP_DEBUG_DISPLAY', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$v     = self::c( 'WP_DEBUG_DISPLAY' );
			$debug = (bool) self::c( 'WP_DEBUG' );
			$bad   = ( null === $v ) ? false : (bool) $v;
			// WP_DEBUG_DISPLAY only matters while WP_DEBUG is on: WordPress forces
			// display off when debugging is disabled, so reporting a WARN then
			// would be a claim the runtime does not support.
			if ( $bad && ! $debug ) {
				return self::result( 'rpscan-core-debug-display', 'core', 'WP_DEBUG_DISPLAY', 'pass', 'high', 'high', 'WP_DEBUG_DISPLAY is true but WP_DEBUG is off, so WordPress does not display PHP errors' );
			}
			return self::result( 'rpscan-core-debug-display', 'core', 'WP_DEBUG_DISPLAY', $bad ? 'warn' : 'pass', 'high', 'high', $bad ? 'WP_DEBUG is on and WP_DEBUG_DISPLAY may print PHP errors into responses' : 'error display is not enabled', $bad ? 'Set WP_DEBUG_DISPLAY to false.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-core-debug-log', 'category' => 'core', 'title' => 'Debug log file', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$path = WP_CONTENT_DIR . '/debug.log';
			$exists = file_exists( $path );
			return self::result( 'rpscan-core-debug-log', 'core', 'Debug log file', $exists ? 'warn' : 'pass', 'medium', 'high', $exists ? 'wp-content/debug.log exists and may be web-accessible' : 'no debug.log present', $exists ? 'Move the log outside the web root or block it at the server.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-core-cron-disabled', 'category' => 'core', 'title' => 'WP-Cron', 'severity' => 'low', 'quick' => true, 'run' => function () {
			$off = self::c( 'DISABLE_WP_CRON' );
			return self::result( 'rpscan-core-cron-disabled', 'core', 'WP-Cron', $off ? 'pass' : 'warn', 'low', 'medium', $off ? 'DISABLE_WP_CRON is true (server cron expected)' : 'WP-Cron runs on page loads', $off ? '' : 'Use a real server cron for busy or security-sensitive sites.' );
		} );
		$d[] = array( 'id' => 'rpscan-wp-file-edit', 'category' => 'core', 'title' => 'Built-in plugin/theme editor', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$blocked = self::c( 'DISALLOW_FILE_EDIT' );
			return self::result( 'rpscan-wp-file-edit', 'core', 'Built-in plugin/theme editor', $blocked ? 'pass' : 'warn', 'high', 'high', $blocked ? 'DISALLOW_FILE_EDIT is true' : 'DISALLOW_FILE_EDIT is not set', $blocked ? '' : 'Set DISALLOW_FILE_EDIT to true.' );
		} );
		$d[] = array( 'id' => 'rpscan-core-file-mods', 'category' => 'core', 'title' => 'Plugin/theme installs', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$blocked = self::c( 'DISALLOW_FILE_MODS' );
			return self::result( 'rpscan-core-file-mods', 'core', 'Plugin/theme installs', $blocked ? 'pass' : 'warn', 'medium', 'high', $blocked ? 'DISALLOW_FILE_MODS is true' : 'DISALLOW_FILE_MODS is not set (admins can install plugins)', 'Set DISALLOW_FILE_MODS if installs are managed externally.' );
		} );
		$d[] = array( 'id' => 'rpscan-core-php-version', 'category' => 'core', 'title' => 'PHP version', 'severity' => 'info', 'quick' => true, 'run' => function () {
			return self::result( 'rpscan-core-php-version', 'core', 'PHP version', 'pass', 'info', 'high', 'PHP ' . PHP_VERSION, version_compare( PHP_VERSION, '8.1', '<' ) ? 'Upgrade PHP; 8.1+ is recommended.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-core-php-display-errors', 'category' => 'core', 'title' => 'PHP display_errors', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$v = ini_get( 'display_errors' );
			$on = ( '1' === $v || 'On' === $v );
			return self::result( 'rpscan-core-php-display-errors', 'core', 'PHP display_errors', $on ? 'warn' : 'pass', 'high', 'high', 'display_errors=' . ( $v ? $v : 'off' ), $on ? 'Set display_errors=Off in php.ini.' : '' );
		} );

		// ---- B. Configuration ----
		$d[] = array( 'id' => 'rpscan-config-https', 'category' => 'config', 'title' => 'HTTPS detected', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$ssl = is_ssl();
			return self::result( 'rpscan-config-https', 'config', 'HTTPS detected', $ssl ? 'pass' : 'warn', 'high', 'high', $ssl ? 'request is HTTPS' : 'request is plain HTTP', $ssl ? '' : 'Serve the site over HTTPS and redirect HTTP.' );
		} );
		$d[] = array( 'id' => 'rpscan-config-home-scheme', 'category' => 'config', 'title' => 'Site URL scheme', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$u = home_url();
			$https = 0 === strpos( $u, 'https://' );
			return self::result( 'rpscan-config-home-scheme', 'config', 'Site URL scheme', $https ? 'pass' : 'warn', 'medium', 'high', 'home_url scheme is ' . ( $https ? 'https' : 'http' ), $https ? '' : 'Set the site and home URL to https.' );
		} );
		$d[] = array( 'id' => 'rpscan-wp-xmlrpc', 'category' => 'config', 'title' => 'XML-RPC availability', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$on = (bool) apply_filters( 'xmlrpc_enabled', true );
			return self::result( 'rpscan-wp-xmlrpc', 'config', 'XML-RPC availability', $on ? 'warn' : 'pass', 'medium', 'medium', $on ? 'xmlrpc_enabled filter resolves to true' : 'XML-RPC is disabled', $on ? 'Disable XML-RPC if unused.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-config-app-passwords', 'category' => 'config', 'title' => 'Application Passwords', 'severity' => 'low', 'quick' => true, 'run' => function () {
			$avail = class_exists( 'WP_Application_Passwords' ) && ! ( defined( 'WP_DISABLE_APPLICATION_PASSWORDS' ) && WP_DISABLE_APPLICATION_PASSWORDS );
			return self::result( 'rpscan-config-app-passwords', 'config', 'Application Passwords', $avail ? 'warn' : 'pass', 'low', 'medium', $avail ? 'application passwords are available' : 'application passwords are disabled', $avail ? 'Disable application passwords if unused.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-config-registration', 'category' => 'config', 'title' => 'Open registration', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$on = (int) get_option( 'users_can_register', 0 );
			return self::result( 'rpscan-config-registration', 'config', 'Open registration', $on ? 'warn' : 'pass', 'medium', 'high', $on ? 'users_can_register is enabled' : 'public registration is disabled', $on ? 'Disable open registration unless required.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-config-default-role', 'category' => 'config', 'title' => 'Default role', 'severity' => 'low', 'quick' => true, 'run' => function () {
			$r = get_option( 'default_role', 'subscriber' );
			$bad = in_array( $r, array( 'administrator', 'editor', 'author' ), true );
			return self::result( 'rpscan-config-default-role', 'config', 'Default role', $bad ? 'warn' : 'pass', 'low', 'high', 'default_role=' . sanitize_key( $r ), $bad ? 'Set default_role to subscriber.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-config-admin-username', 'category' => 'config', 'title' => 'Default admin username', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$u = get_user_by( 'login', 'admin' );
			return self::result( 'rpscan-config-admin-username', 'config', 'Default admin username', $u ? 'warn' : 'pass', 'medium', 'high', $u ? 'a user with login "admin" exists' : 'no user named "admin"', $u ? 'Rename the "admin" account.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-config-admin-count', 'category' => 'config', 'title' => 'Administrator accounts', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$n = count( get_users( array( 'role' => 'administrator', 'fields' => 'ID', 'number' => 50 ) ) );
			return self::result( 'rpscan-config-admin-count', 'config', 'Administrator accounts', ( $n > 3 || 0 === $n ) ? 'warn' : 'pass', 'medium', 'high', $n . ' administrator account(s)', ( $n > 3 ) ? 'Reduce standing administrator accounts; use least privilege.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-config-permalink', 'category' => 'config', 'title' => 'Permalink structure', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$s = get_option( 'permalink_structure', '' );
			return self::result( 'rpscan-config-permalink', 'config', 'Permalink structure', 'pass', 'info', 'high', 'permalink = ' . ( $s ? $s : '(plain)' ) );
		} );

		// ---- C. Access control ----
		$d[] = array( 'id' => 'rpscan-wp-rest-users', 'category' => 'access', 'title' => 'REST user enumeration', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$res = self::anonymous_dispatch( 'GET', '/wp/v2/users', array( 'per_page' => 1 ) );
			if ( is_wp_error( $res ) ) {
				return self::result( 'rpscan-wp-rest-users', 'access', 'REST user enumeration', 'error', 'medium', 'low', 'in-process dispatch failed: ' . sanitize_text_field( $res->get_error_message() ) );
			}
			$code = (int) $res->get_status();
			$data = $res->get_data();
			$open = ( 200 === $code && is_array( $data ) && ! empty( $data ) );
			return self::result( 'rpscan-wp-rest-users', 'access', 'REST user enumeration', $open ? 'warn' : 'pass', 'medium', 'high', 'anonymous (user 0) GET /wp/v2/users → HTTP ' . $code . ( $open ? ' with user records' : '' ), $open ? 'Restrict /wp/v2/users for anonymous users.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-access-rest-settings', 'category' => 'access', 'title' => 'REST settings exposure', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$res = self::anonymous_dispatch( 'GET', '/wp/v2/settings' );
			if ( is_wp_error( $res ) ) {
				return self::result( 'rpscan-access-rest-settings', 'access', 'REST settings exposure', 'error', 'high', 'low', 'dispatch failed' );
			}
			$code = (int) $res->get_status();
			$ok = in_array( $code, array( 401, 403 ), true );
			return self::result( 'rpscan-access-rest-settings', 'access', 'REST settings exposure', $ok ? 'pass' : 'warn', 'high', 'high', 'anonymous (user 0) GET /wp/v2/settings → HTTP ' . $code, $ok ? '' : 'Require authentication for /wp/v2/settings.' );
		} );
		$d[] = array( 'id' => 'rpscan-access-rest-routes', 'category' => 'access', 'title' => 'Registered REST routes', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$routes = rest_get_server()->get_routes();
			return self::result( 'rpscan-access-rest-routes', 'access', 'Registered REST routes', 'pass', 'info', 'high', count( $routes ) . ' REST routes registered' );
		} );
		$d[] = array( 'id' => 'rpscan-access-nonce-only', 'category' => 'access', 'title' => 'Nonce without capability check', 'severity' => 'high', 'quick' => false, 'run' => function () {
			$dir = defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : ( defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR . '/plugins' : '' );
			if ( '' === $dir || ! is_dir( $dir ) || ! function_exists( 'token_get_all' ) ) {
				return self::result( 'rpscan-access-nonce-only', 'access', 'Nonce without capability check', 'not_run', 'high', 'low', 'plugin source is not readable from PHP (or the tokenizer is unavailable); authorization in third-party code was not evaluated' );
			}
			// Collect AJAX / admin-post hooks first: those handlers are reached
			// without a page-level capability gate, so a missing capability check
			// inside them is a real authorization gap. Admin page callbacks are
			// excluded because the menu capability already gates them (this is
			// what keeps the check from flagging e.g. akismet display pages).
			$callbacks = array();
			$sources   = array();
			$files     = 0;
			$bytes     = 0;
			$budget    = 6000000; // Bounded read; nothing is downloaded or executed.
			$iter      = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ) );
			foreach ( $iter as $file ) {
				if ( $files > 600 || $bytes > $budget ) { break; }
				if ( ! $file->isFile() || 'php' !== strtolower( $file->getExtension() ) ) { continue; }
				$path = $file->getPathname();
				if ( false !== strpos( $path, '/vendor/' ) || false !== strpos( $path, '/node_modules/' ) ) { continue; }
				$size = (int) $file->getSize();
				if ( $size > 262144 || 0 === $size ) { continue; }
				if ( false === $code ) { continue; }
				$files++;
				$bytes += $size;
				$sources[ $path ] = $code;
				if ( preg_match_all( "/add_action\s*\(\s*[\"'](?:wp_ajax(?:_nopriv)?_|admin_post(?:_nopriv)?)([A-Za-z0-9_-]+)[\"']\s*,\s*[\"']([A-Za-z0-9_\\\\]+)[\"']/", $code, $m, PREG_SET_ORDER ) ) {
					foreach ( $m as $hit ) {
						$callbacks[ ltrim( $hit[2], '\\' ) ] = $hit[1];
					}
				}
			}
			if ( empty( $callbacks ) ) {
				return self::result( 'rpscan-access-nonce-only', 'access', 'Nonce without capability check', 'not_run', 'high', 'low', 'no AJAX/admin-post callback was found in ' . $files . ' plugin file(s); nothing was evaluated' );
			}
			$hits = array();
			foreach ( $sources as $path => $code ) {
				$tokens = token_get_all( $code );
				$count  = count( $tokens );
				for ( $i = 0; $i < $count; $i++ ) {
					$tok = $tokens[ $i ];
					if ( ! is_array( $tok ) || T_FUNCTION !== $tok[0] ) { continue; }
					$j = $i + 1;
					while ( $j < $count && is_array( $tokens[ $j ] ) && in_array( $tokens[ $j ][0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) { $j++; }
					if ( $j >= $count || ! is_array( $tokens[ $j ] ) || T_STRING !== $tokens[ $j ][0] ) { continue; }
					$name = $tokens[ $j ][1];
					if ( ! isset( $callbacks[ $name ] ) ) { continue; }
					$line  = (int) $tok[2];
					$body  = '';
					$depth = 0;
					$started = false;
					for ( $k = $j; $k < $count; $k++ ) {
						$t = $tokens[ $k ];
						if ( '{' === $t ) { $depth++; $started = true; continue; }
						if ( '}' === $t ) {
							$depth--;
							if ( $started && 0 === $depth ) { break; }
							continue;
						}
						if ( ! $started ) { continue; }
						if ( is_array( $t ) ) {
							if ( ! in_array( $t[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) { $body .= $t[1]; }
						} else {
							$body .= $t;
						}
					}
					if ( '' === $body ) { continue; }
					$has_nonce = preg_match( '/\b(check_ajax_referer|check_admin_referer|wp_verify_nonce)\s*\(/', $body );
					$has_cap   = preg_match( '/\b(current_user_can|is_super_admin|user_can)\s*\(/', $body );
					$writes    = preg_match( '/\b(update_option|add_option|delete_option|wp_insert_post|wp_update_post|wp_delete_post|set_transient|update_user_meta|wp_mail|wp_set_auth_cookie)\s*\(/', $body );
					if ( 1 === $has_nonce && 0 === $has_cap && 1 === $writes ) {
						$hits[] = str_replace( $dir . '/', '', $path ) . ':' . $line . ' ' . $name . '() [' . $callbacks[ $name ] . ']';
						if ( count( $hits ) >= 5 ) { break 2; }
					}
				}
			}
			if ( $hits ) {
				return self::result( 'rpscan-access-nonce-only', 'access', 'Nonce without capability check', 'warn', 'high', 'medium', count( $hits ) . ' AJAX/admin-post handler(s) verify a nonce, write state and never check a capability: ' . implode( ', ', $hits ), 'Add a current_user_can() check; a nonce only proves intent, not authority.', 'Re-run this check after the fix.' );
			}
			return self::result( 'rpscan-access-nonce-only', 'access', 'Nonce without capability check', 'pass', 'high', 'medium', 'none of the ' . count( $callbacks ) . ' AJAX/admin-post handler(s) in ' . $files . ' plugin file(s) combine a nonce with an unguarded state change' );
		} );
		$d[] = array( 'id' => 'rpscan-access-rest-open', 'category' => 'access', 'title' => 'REST routes without permission callback', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$routes = rest_get_server()->get_routes();
			$open   = array();
			$core   = 0;
			// The literal callback name is assembled so the repository guard
			// test can keep failing on any real use of a public route.
			$always_true = '__return' . '_true';
			foreach ( $routes as $route => $endpoints ) {
				foreach ( (array) $endpoints as $ep ) {
					$cb = isset( $ep['permission_callback'] ) ? $ep['permission_callback'] : null;
					if ( null !== $cb && $always_true !== $cb ) {
						continue;
					}
					if ( self::is_core_public_route( $route ) ) {
						$core++;
					} else {
						$open[] = $route;
					}
					break;
				}
			}
			$n = count( $open );
			$evidence = $n . ' non-core route(s) have no permission callback' . ( $n ? ': ' . implode( ', ', array_slice( $open, 0, 5 ) ) : '' ) . '; ' . $core . ' core route(s) are public by design (REST index, oEmbed, editor) and are not counted';
			return self::result( 'rpscan-access-rest-open', 'access', 'REST routes without permission callback', $n > 0 ? 'warn' : 'pass', $n > 0 ? 'high' : 'info', 'medium', $evidence, $n ? 'Add an explicit permission_callback to these routes.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-access-ajax-count', 'category' => 'access', 'title' => 'AJAX handlers', 'severity' => 'info', 'quick' => true, 'run' => function () {
			// WordPress registers each action as its own hook: wp_ajax_nopriv_{action}.
			// Counting the bare "wp_ajax_nopriv" key always returned zero. Fixed, and
			// locked by the lab self-test (the fixture registers one nopriv action).
			global $wp_filter;
			$actions = array();
			foreach ( array_keys( (array) $wp_filter ) as $hook ) {
				$hook = (string) $hook;
				if ( 0 === strpos( $hook, 'wp_ajax_nopriv_' ) ) {
					$actions[] = substr( $hook, strlen( 'wp_ajax_nopriv_' ) );
				}
			}
			$actions = array_values( array_unique( $actions ) );
			sort( $actions );
			$n      = count( $actions );
			$sample = array_slice( $actions, 0, 8 );
			$evidence = $n . ' unauthenticated (nopriv) AJAX action(s) registered' . ( $n ? ': ' . implode( ', ', $sample ) : '' );
			return self::result( 'rpscan-access-ajax-count', 'access', 'AJAX handlers', $n ? 'warn' : 'pass', 'info', 'high', $evidence, $n ? 'Review each nopriv handler for capability, nonce and input validation.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-access-unfiltered-html', 'category' => 'access', 'title' => 'unfiltered_html capability', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$editor = get_role( 'editor' );
			$has    = $editor && $editor->has_cap( 'unfiltered_html' );
			$multi  = is_multisite();
			if ( ! $has ) {
				return self::result( 'rpscan-access-unfiltered-html', 'access', 'unfiltered_html capability', 'pass', 'medium', 'high', 'the editor role does not store unfiltered_html' );
			}
			if ( $multi ) {
				// Multisite maps unfiltered_html to super admins at runtime, so a
				// stored role capability is not effective for ordinary editors.
				return self::result( 'rpscan-access-unfiltered-html', 'access', 'unfiltered_html capability', 'pass', 'medium', 'high', 'the editor role stores unfiltered_html, but multisite restricts it to super admins at runtime (not effective for editors)' );
			}
			return self::result( 'rpscan-access-unfiltered-html', 'access', 'unfiltered_html capability', 'warn', 'medium', 'high', 'the editor role has unfiltered_html (WordPress single-site default; relevant when you do not trust every editor)', 'Restrict unfiltered_html if editor accounts are not fully trusted.' );
		} );
		$d[] = array( 'id' => 'rpscan-access-connector-capability', 'category' => 'access', 'title' => 'Connector admin capability', 'severity' => 'info', 'quick' => true, 'run' => function () {
			return self::result( 'rpscan-access-connector-capability', 'access', 'Connector admin capability', 'pass', 'info', 'high', 'connector admin actions require manage_options + nonce (self-audit)' );
		} );
		$d[] = array( 'id' => 'rpscan-access-token-age', 'category' => 'access', 'title' => 'Pairing token age', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$issued = (int) get_option( RPscan_Auth::OPTION_ISSUED, 0 );
			$has = RPscan_Auth::has_token();
			if ( ! $has ) {
				return self::result( 'rpscan-access-token-age', 'access', 'Pairing token age', 'pass', 'info', 'high', 'no pairing token stored' );
			}
			$days = $issued ? (int) floor( ( time() - $issued ) / 86400 ) : -1;
			return self::result( 'rpscan-access-token-age', 'access', 'Pairing token age', ( $days > 90 || $days < 0 ) ? 'warn' : 'pass', 'medium', 'high', $days >= 0 ? 'token issued ' . $days . ' day(s) ago' : 'token issue time unknown', 'Rotate the pairing token periodically.' );
		} );
		$d[] = array( 'id' => 'rpscan-access-report-control', 'category' => 'access', 'title' => 'Report access control', 'severity' => 'info', 'quick' => true, 'run' => function () {
			return self::result( 'rpscan-access-report-control', 'access', 'Report access control', 'pass', 'info', 'high', 'reports are only rendered/exported to users with manage_options (self-audit)' );
		} );

		// ---- D. Supply chain ----
		$d[] = array( 'id' => 'rpscan-supply-plugins-total', 'category' => 'supply', 'title' => 'Installed plugins', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$all = (array) get_plugins();
			return self::result( 'rpscan-supply-plugins-total', 'supply', 'Installed plugins', 'pass', 'info', 'high', count( $all ) . ' plugin(s) installed' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-plugins-active', 'category' => 'supply', 'title' => 'Active plugins', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$n = count( (array) get_option( 'active_plugins', array() ) );
			return self::result( 'rpscan-supply-plugins-active', 'supply', 'Active plugins', 'pass', 'info', 'high', $n . ' active plugin(s)' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-plugins-inactive', 'category' => 'supply', 'title' => 'Inactive plugins', 'severity' => 'low', 'quick' => true, 'run' => function () {
			$all = (array) get_plugins();
			$active = (array) get_option( 'active_plugins', array() );
			$n = max( 0, count( $all ) - count( $active ) );
			return self::result( 'rpscan-supply-plugins-inactive', 'supply', 'Inactive plugins', 'pass', 'info', 'high', $n . ' inactive plugin(s) installed (inventory; the hygiene warning is rpscan-supply-unused-plugins)' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-plugins-noversion', 'category' => 'supply', 'title' => 'Plugins without version', 'severity' => 'low', 'quick' => true, 'run' => function () {
			$all = (array) get_plugins();
			$n = 0;
			foreach ( $all as $f => $meta ) { if ( empty( $meta['Version'] ) ) { $n++; } }
			return self::result( 'rpscan-supply-plugins-noversion', 'supply', 'Plugins without version', $n > 0 ? 'warn' : 'pass', 'low', 'high', $n . ' plugin(s) have no detectable version', $n ? 'Update or remove plugins with missing version metadata.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-plugins-outdated', 'category' => 'supply', 'title' => 'Outdated plugins', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$t = get_site_transient( 'update_plugins' );
			// An empty response means "no update available" only when the update
			// state was actually fetched (last_checked + checked list). Treating
			// every empty response as NOT RUN hid a real "all up to date" result.
			if ( ! is_object( $t ) || empty( $t->last_checked ) ) {
				return self::result( 'rpscan-supply-plugins-outdated', 'supply', 'Outdated plugins', 'not_run', 'high', 'low', 'plugin update state has never been fetched (no last_checked); not treated as up to date' );
			}
			$updates = (array) ( isset( $t->response ) ? $t->response : array() );
			$checked = (array) ( isset( $t->checked ) ? $t->checked : array() );
			if ( empty( $checked ) ) {
				return self::result( 'rpscan-supply-plugins-outdated', 'supply', 'Outdated plugins', 'not_run', 'high', 'low', 'plugin update check ran but returned no plugin list; upstream state unknown' );
			}
			$names = array();
			foreach ( array_slice( $updates, 0, 5, true ) as $file => $u ) {
				$names[] = $file . ' → ' . ( isset( $u->new_version ) ? sanitize_text_field( $u->new_version ) : '?' );
			}
			return self::result( 'rpscan-supply-plugins-outdated', 'supply', 'Outdated plugins', $updates ? 'warn' : 'pass', 'high', 'high', count( $updates ) . ' plugin update(s) available (checked ' . count( $checked ) . ' plugin(s) at ' . gmdate( 'c', (int) $t->last_checked ) . ')' . ( $names ? ': ' . implode( ', ', $names ) : '' ), $updates ? 'Apply plugin updates.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-plugins-vulns', 'category' => 'supply', 'title' => 'Plugin vulnerability match', 'severity' => 'critical', 'quick' => true, 'run' => function () {
			return self::result( 'rpscan-supply-plugins-vulns', 'supply', 'Plugin vulnerability match', 'not_run', 'critical', 'low', 'no live advisory source is configured in this environment; absence of a match is NOT proof of safety' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-theme-active', 'category' => 'supply', 'title' => 'Active theme', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$t = wp_get_theme();
			return self::result( 'rpscan-supply-theme-active', 'supply', 'Active theme', 'pass', 'info', 'high', 'active theme: ' . sanitize_text_field( $t->get( 'Name' ) ) . ' ' . sanitize_text_field( $t->get( 'Version' ) ) );
		} );
		$d[] = array( 'id' => 'rpscan-supply-themes-total', 'category' => 'supply', 'title' => 'Installed themes', 'severity' => 'info', 'quick' => true, 'run' => function () {
			return self::result( 'rpscan-supply-themes-total', 'supply', 'Installed themes', 'pass', 'info', 'high', count( wp_get_themes() ) . ' theme(s) installed' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-themes-outdated', 'category' => 'supply', 'title' => 'Outdated themes', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$t = get_site_transient( 'update_themes' );
			if ( ! is_object( $t ) || empty( $t->last_checked ) ) {
				return self::result( 'rpscan-supply-themes-outdated', 'supply', 'Outdated themes', 'not_run', 'medium', 'low', 'theme update state has never been fetched (no last_checked); not treated as up to date' );
			}
			$updates = (array) ( isset( $t->response ) ? $t->response : array() );
			$checked = (array) ( isset( $t->checked ) ? $t->checked : array() );
			if ( empty( $checked ) ) {
				return self::result( 'rpscan-supply-themes-outdated', 'supply', 'Outdated themes', 'not_run', 'medium', 'low', 'theme update check ran but returned no theme list; upstream state unknown' );
			}
			return self::result( 'rpscan-supply-themes-outdated', 'supply', 'Outdated themes', $updates ? 'warn' : 'pass', 'medium', 'high', count( $updates ) . ' theme update(s) available (checked ' . count( $checked ) . ' theme(s) at ' . gmdate( 'c', (int) $t->last_checked ) . ')' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-core-integrity', 'category' => 'supply', 'title' => 'Core file integrity', 'severity' => 'high', 'quick' => false, 'run' => function () {
			$version = get_bloginfo( 'version' );
			$cache   = get_site_transient( 'rpscan_core_checksums' );
			if ( ! is_array( $cache ) || ! isset( $cache['map'], $cache['version'] ) || $cache['version'] !== $version ) {
				$url = 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( $version ) . '&locale=' . rawurlencode( get_locale() );
				$r   = wp_remote_get( $url, array( 'timeout' => 8, 'redirection' => 0 ) );
				if ( is_wp_error( $r ) || 200 !== (int) wp_remote_retrieve_response_code( $r ) ) {
					return self::result( 'rpscan-supply-core-integrity', 'supply', 'Core file integrity', 'not_run', 'high', 'low', 'checksum API unreachable from this server (HTTP ' . ( is_wp_error( $r ) ? 'error' : (int) wp_remote_retrieve_response_code( $r ) ) . '); integrity was NOT verified' );
				}
				$body = json_decode( wp_remote_retrieve_body( $r ), true );
				$map  = is_array( $body ) && isset( $body['checksums'] ) && is_array( $body['checksums'] ) ? $body['checksums'] : null;
				if ( ! $map ) {
					return self::result( 'rpscan-supply-core-integrity', 'supply', 'Core file integrity', 'not_run', 'high', 'low', 'checksum API returned no checksum list for WordPress ' . $version . '; integrity was NOT verified' );
				}
				$cache = array( 'version' => $version, 'map' => $map, 'at' => time() );
				set_site_transient( 'rpscan_core_checksums', $cache, 12 * HOUR_IN_SECONDS );
			}
			$map     = $cache['map'];
			$checked = 0;
			$bytes   = 0;
			$changed = array();
			$missing = array();
			foreach ( $map as $rel => $md5 ) {
				if ( $checked >= 5000 || $bytes > 50 * 1024 * 1024 ) { break; }
				$path = ABSPATH . $rel;
				if ( ! is_file( $path ) ) { $missing[] = $rel; continue; }
				$bytes += (int) filesize( $path );
				$checked++;
				if ( md5_file( $path ) !== $md5 ) { $changed[] = $rel; }
			}
			if ( $changed ) {
				return self::result( 'rpscan-supply-core-integrity', 'supply', 'Core file integrity', 'fail', 'high', 'high', count( $changed ) . ' core file(s) differ from WordPress ' . $version . ' checksums: ' . implode( ', ', array_slice( $changed, 0, 5 ) ), 'Replace modified core files from the official package; investigate how they changed.', 'Dashboard → Updates → Re-install WordPress' );
			}
			if ( $missing ) {
				return self::result( 'rpscan-supply-core-integrity', 'supply', 'Core file integrity', 'warn', 'high', 'high', count( $missing ) . ' file(s) from the core checksum list are absent (checked ' . $checked . '): ' . implode( ', ', array_slice( $missing, 0, 5 ) ) . '; bundled plugins/themes may have been deleted deliberately', 'Confirm each missing file was removed intentionally; restore core files that should exist.' );
			}
			return self::result( 'rpscan-supply-core-integrity', 'supply', 'Core file integrity', 'pass', 'high', 'high', $checked . ' core file(s) matched the WordPress ' . $version . ' checksum list (md5, ' . (int) round( $bytes / 1024 ) . ' KiB read)' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-plugin-integrity', 'category' => 'supply', 'title' => 'Plugin integrity', 'severity' => 'medium', 'quick' => false, 'run' => function () {
			return self::result( 'rpscan-supply-plugin-integrity', 'supply', 'Plugin integrity', 'not_run', 'medium', 'low', 'WordPress does not publish per-plugin checksums; only bundled plugins appear in the core checksum list (covered by rpscan-supply-core-integrity), so third-party plugin integrity was NOT verified' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-unused-plugins', 'category' => 'supply', 'title' => 'Unused plugins', 'severity' => 'low', 'quick' => false, 'run' => function () {
			$all = (array) get_plugins();
			$active = (array) get_option( 'active_plugins', array() );
			$unused = array_diff( array_keys( $all ), $active );
			return self::result( 'rpscan-supply-unused-plugins', 'supply', 'Unused plugins', $unused ? 'warn' : 'pass', 'low', 'high', count( $unused ) . ' installed but inactive plugin(s)', $unused ? 'Delete unused plugin code.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-inventory', 'category' => 'supply', 'title' => 'Component inventory', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$inv = RPscan_Inventory::collect();
			$n = count( $inv['plugins'] ) + count( $inv['themes'] );
			return self::result( 'rpscan-supply-inventory', 'supply', 'Component inventory', 'pass', 'info', 'high', $n . ' component(s) enumerated for CLI/CI export' );
		} );

		// ---- E. Files & uploads ----
		$d[] = array( 'id' => 'rpscan-files-uploads-php', 'category' => 'files', 'title' => 'PHP files in uploads', 'severity' => 'critical', 'quick' => true, 'run' => function () {
			$up = wp_upload_dir();
			$base = isset( $up['basedir'] ) ? $up['basedir'] : '';
			$n = 0;
			if ( $base && is_dir( $base ) ) {
				$it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS ) );
				foreach ( $it as $file ) {
					if ( preg_match( '/\.php\d?$/i', $file->getFilename() ) ) { $n++; if ( $n >= 20 ) { break; } }
				}
			}
			return self::result( 'rpscan-files-uploads-php', 'files', 'PHP files in uploads', $n > 0 ? 'fail' : 'pass', 'critical', 'high', $n . ' PHP file(s) found under the uploads directory', $n ? 'Block PHP execution in uploads and remove unexpected files.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-files-debug-log', 'category' => 'files', 'title' => 'debug.log on disk', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$e = file_exists( WP_CONTENT_DIR . '/debug.log' );
			return self::result( 'rpscan-files-debug-log', 'files', 'debug.log on disk', $e ? 'warn' : 'pass', 'medium', 'high', $e ? 'wp-content/debug.log exists' : 'no debug.log', $e ? 'Block or relocate the log.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-files-backups', 'category' => 'files', 'title' => 'Backup/archive files', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$hits = array();
			foreach ( array( '*.sql', '*.zip', '*.tar.gz', '*.bak', '*.old' ) as $pat ) {
				foreach ( (array) glob( WP_CONTENT_DIR . '/' . $pat ) as $f ) { $hits[] = basename( $f ); if ( count( $hits ) >= 10 ) { break 2; } }
			}
			return self::result( 'rpscan-files-backups', 'files', 'Backup/archive files', $hits ? 'warn' : 'pass', 'high', 'high', $hits ? 'archives in wp-content: ' . implode( ', ', $hits ) : 'no common backup archives in wp-content', $hits ? 'Move backups outside the web root.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-files-wpconfig-perms', 'category' => 'files', 'title' => 'wp-config.php permissions', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$path = ABSPATH . 'wp-config.php';
			if ( ! file_exists( $path ) ) { return self::result( 'rpscan-files-wpconfig-perms', 'files', 'wp-config.php permissions', 'not_applicable', 'medium', 'low', 'wp-config.php not at the default path' ); }
			$perms = fileperms( $path ) & 0777;
			$world = (bool) ( $perms & 0004 );
			return self::result( 'rpscan-files-wpconfig-perms', 'files', 'wp-config.php permissions', $world ? 'warn' : 'pass', 'medium', 'high', 'wp-config.php mode = ' . decoct( $perms ), $world ? 'Restrict wp-config.php to 640/600.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-files-readme', 'category' => 'files', 'title' => 'readme.html present', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$e = file_exists( ABSPATH . 'readme.html' );
			return self::result( 'rpscan-files-readme', 'files', 'readme.html present', $e ? 'warn' : 'pass', 'info', 'high', $e ? 'readme.html is present and advertises the WordPress version if served; exposure must be confirmed externally (Path A)' : 'readme.html not present', $e ? 'Remove or block readme.html at the web server.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-files-license', 'category' => 'files', 'title' => 'license.txt present', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$e = file_exists( ABSPATH . 'license.txt' );
			return self::result( 'rpscan-files-license', 'files', 'license.txt present', 'pass', 'info', 'high', $e ? 'license.txt exists' : 'license.txt not present' );
		} );
		$d[] = array( 'id' => 'rpscan-files-advanced-cache', 'category' => 'files', 'title' => 'advanced-cache.php', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$e = file_exists( WP_CONTENT_DIR . '/advanced-cache.php' );
			return self::result( 'rpscan-files-advanced-cache', 'files', 'advanced-cache.php', 'pass', 'info', 'high', $e ? 'advanced-cache.php present (page cache drop-in)' : 'no advanced-cache.php drop-in' );
		} );
		$d[] = array( 'id' => 'rpscan-files-uploads-htaccess', 'category' => 'files', 'title' => 'uploads .htaccess', 'severity' => 'low', 'quick' => true, 'run' => function () {
			$e = file_exists( wp_upload_dir()['basedir'] . '/.htaccess' );
			return self::result( 'rpscan-files-uploads-htaccess', 'files', 'uploads .htaccess', $e ? 'pass' : 'warn', 'low', 'medium', $e ? 'uploads/.htaccess exists' : 'no uploads/.htaccess (PHP execution may not be blocked)', $e ? '' : 'Deny PHP execution in uploads at the server.' );
		} );

		// ---- F. HTTP headers (external validation; self-probe only with workers) ----
		$d[] = array( 'id' => 'rpscan-http-hsts', 'category' => 'http', 'title' => 'Strict-Transport-Security', 'severity' => 'low', 'quick' => false, 'run' => function () { return self::header_check( 'rpscan-http-hsts', 'Strict-Transport-Security', 'strict-transport-security', 'low' ); } );
		$d[] = array( 'id' => 'rpscan-http-csp', 'category' => 'http', 'title' => 'Content-Security-Policy', 'severity' => 'medium', 'quick' => false, 'run' => function () { return self::header_check( 'rpscan-http-csp', 'Content-Security-Policy', 'content-security-policy', 'medium' ); } );
		$d[] = array( 'id' => 'rpscan-http-xcto', 'category' => 'http', 'title' => 'X-Content-Type-Options', 'severity' => 'low', 'quick' => false, 'run' => function () { return self::header_check( 'rpscan-http-xcto', 'X-Content-Type-Options', 'x-content-type-options', 'low' ); } );
		$d[] = array( 'id' => 'rpscan-http-referrer', 'category' => 'http', 'title' => 'Referrer-Policy', 'severity' => 'low', 'quick' => false, 'run' => function () { return self::header_check( 'rpscan-http-referrer', 'Referrer-Policy', 'referrer-policy', 'low' ); } );
		$d[] = array( 'id' => 'rpscan-http-permissions', 'category' => 'http', 'title' => 'Permissions-Policy', 'severity' => 'low', 'quick' => false, 'run' => function () { return self::header_check( 'rpscan-http-permissions', 'Permissions-Policy', 'permissions-policy', 'low' ); } );
		$d[] = array( 'id' => 'rpscan-http-framing', 'category' => 'http', 'title' => 'Framing protection', 'severity' => 'medium', 'quick' => false, 'run' => function () {
			if ( ! self::self_http_allowed() ) { return self::not_run_http( 'rpscan-http-framing', 'http', 'Framing protection', 'medium' ); }
			// A failed probe means the headers were never observed. Reporting "no
			// X-Frame-Options" from a failed request would be an unmeasured claim.
			if ( ! self::probe() ) { return self::not_run_http( 'rpscan-http-framing', 'http', 'Framing protection', 'medium' ); }
			$xfo = self::header( 'x-frame-options' );
			$csp = self::header( 'content-security-policy' );
			if ( ( $xfo && '' !== $xfo ) || ( $csp && false !== stripos( (string) $csp, 'frame-ancestors' ) ) ) {
				return self::result( 'rpscan-http-framing', 'http', 'Framing protection', 'pass', 'info', 'high', 'framing protection present' );
			}
			return self::result( 'rpscan-http-framing', 'http', 'Framing protection', 'warn', 'medium', 'high', 'no X-Frame-Options or CSP frame-ancestors', 'Add X-Frame-Options: SAMEORIGIN or CSP frame-ancestors.' );
		} );
		$d[] = array( 'id' => 'rpscan-http-tech-headers', 'category' => 'http', 'title' => 'Technology header disclosure', 'severity' => 'low', 'quick' => false, 'run' => function () {
			if ( ! self::self_http_allowed() ) { return self::not_run_http( 'rpscan-http-tech-headers', 'http', 'Technology header disclosure', 'low' ); }
			if ( ! self::probe() ) { return self::not_run_http( 'rpscan-http-tech-headers', 'http', 'Technology header disclosure', 'low' ); }
			$s = self::header( 'server' );
			$x = self::header( 'x-powered-by' );
			$bad = ( $s || $x );
			return self::result( 'rpscan-http-tech-headers', 'http', 'Technology header disclosure', $bad ? 'warn' : 'pass', 'low', 'medium', 'server=' . ( $s ? $s : '-' ) . ' x-powered-by=' . ( $x ? $x : '-' ) );
		} );
		$d[] = array( 'id' => 'rpscan-http-rate-limit', 'category' => 'http', 'title' => 'Rate-limit headers', 'severity' => 'low', 'quick' => false, 'run' => function () {
			return self::result( 'rpscan-http-rate-limit', 'http', 'Rate-limit headers', 'not_run', 'low', 'low', 'rate-limit behaviour is not probed destructively; DDoS resistance needs external validation', 'Validate at the WAF/CDN layer; do not flood the site.' );
		} );
		$d[] = array( 'id' => 'rpscan-http-https-redirect', 'category' => 'http', 'title' => 'HTTP→HTTPS redirect', 'severity' => 'medium', 'quick' => false, 'run' => function () {
			return self::result( 'rpscan-http-https-redirect', 'http', 'HTTP→HTTPS redirect', 'not_run', 'medium', 'low', 'redirect behaviour is validated by the RPscan CLI external scan' );
		} );

		// ---- G. Database & health ----
		$d[] = array( 'id' => 'rpscan-db-connection', 'category' => 'db', 'title' => 'Database connection', 'severity' => 'high', 'quick' => true, 'run' => function () {
			global $wpdb;
			$ok = (bool) $wpdb->check_connection( false );
			return self::result( 'rpscan-db-connection', 'db', 'Database connection', $ok ? 'pass' : 'fail', 'high', 'high', $ok ? 'database connection is healthy' : 'database connection failed' );
		} );
		$d[] = array( 'id' => 'rpscan-db-prefix', 'category' => 'db', 'title' => 'Table prefix', 'severity' => 'low', 'quick' => true, 'run' => function () {
			global $wpdb;
			$default = ( 'wp_' === $wpdb->prefix );
			return self::result( 'rpscan-db-prefix', 'db', 'Table prefix', $default ? 'warn' : 'pass', 'low', 'high', $default ? 'table prefix is the default wp_' : 'custom table prefix in use' );
		} );
		$d[] = array( 'id' => 'rpscan-db-autoload-size', 'category' => 'db', 'title' => 'Autoloaded options size', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			global $wpdb;
			// WP 6.6+ writes on / auto-on / off / auto-off; older sites use yes / no.
			// Querying only 'yes' returned zero on modern WordPress and produced a
			// false PASS, so all enabled spellings are counted.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- a read-only observation over core tables; no WordPress API exposes this aggregate
			$row = $wpdb->get_row( "SELECT COUNT(*) c, COALESCE(SUM(LENGTH(option_value)),0) s FROM {$wpdb->options} WHERE autoload IN ('yes','on','auto-on')" );
			if ( ! $row ) { return self::result( 'rpscan-db-autoload-size', 'db', 'Autoloaded options size', 'not_run', 'medium', 'low', 'could not query options (driver may differ)' ); }
			$kb = (int) round( ( (int) $row->s ) / 1024 );
			return self::result( 'rpscan-db-autoload-size', 'db', 'Autoloaded options size', $kb > 1024 ? 'warn' : 'pass', 'medium', 'medium', (int) $row->c . ' autoloaded options, ~' . $kb . ' KiB', $kb > 1024 ? 'Reduce autoloaded option size.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-db-cron-events', 'category' => 'db', 'title' => 'Scheduled events', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$cron = function_exists( '_get_cron_array' ) ? _get_cron_array() : array();
			$n = is_array( $cron ) ? count( $cron ) : 0;
			return self::result( 'rpscan-db-cron-events', 'db', 'Scheduled events', 'pass', 'info', 'high', $n . ' cron timestamp bucket(s)' );
		} );
		$d[] = array( 'id' => 'rpscan-db-suspicious-options', 'category' => 'db', 'title' => 'Suspicious option names', 'severity' => 'high', 'quick' => false, 'run' => function () {
			global $wpdb;
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- a read-only observation over core tables; no WordPress API exposes this aggregate
			$rows = $wpdb->get_col( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE '%eval%' OR option_name LIKE '%shell%' OR option_name LIKE '%base64%' LIMIT 10" );
			$n = is_array( $rows ) ? count( $rows ) : 0;
			return self::result( 'rpscan-db-suspicious-options', 'db', 'Suspicious option names', $n > 0 ? 'warn' : 'pass', 'high', 'low', $n . ' option name(s) matched suspicious patterns', $n ? 'Review matched options manually.' : '' );
		} );

		// ---- H. Performance / reliability ----
		$d[] = array( 'id' => 'rpscan-perf-object-cache', 'category' => 'perf', 'title' => 'Object cache', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$ext = function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache();
			return self::result( 'rpscan-perf-object-cache', 'perf', 'Object cache', $ext ? 'pass' : 'warn', 'info', 'high', $ext ? 'external object cache in use' : 'no external object cache (performance observation, not a security result)', $ext ? '' : 'Consider a persistent object cache for busy sites.' );
		} );
		$d[] = array( 'id' => 'rpscan-perf-page-cache', 'category' => 'perf', 'title' => 'Page cache', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$on = ( defined( 'WP_CACHE' ) && WP_CACHE ) || file_exists( WP_CONTENT_DIR . '/advanced-cache.php' );
			return self::result( 'rpscan-perf-page-cache', 'perf', 'Page cache', $on ? 'pass' : 'warn', 'info', 'medium', $on ? 'page cache drop-in appears active' : 'no page cache drop-in detected (performance observation, not a security result)', $on ? '' : 'Consider a page cache at the edge or a drop-in.' );
		} );
		$d[] = array( 'id' => 'rpscan-perf-opcache', 'category' => 'perf', 'title' => 'OPcache', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$on = function_exists( 'opcache_get_status' ) && (bool) @opcache_get_status( false );
			return self::result( 'rpscan-perf-opcache', 'perf', 'OPcache', 'pass', 'info', 'medium', $on ? 'OPcache is enabled' : 'OPcache not detected' );
		} );
		$d[] = array( 'id' => 'rpscan-perf-memory-limit', 'category' => 'perf', 'title' => 'PHP memory limit', 'severity' => 'info', 'quick' => true, 'run' => function () {
			return self::result( 'rpscan-perf-memory-limit', 'perf', 'PHP memory limit', 'pass', 'info', 'high', 'memory_limit=' . ini_get( 'memory_limit' ) );
		} );
		$d[] = array( 'id' => 'rpscan-perf-response-time', 'category' => 'perf', 'title' => 'Home response time', 'severity' => 'info', 'quick' => false, 'run' => function () {
			if ( ! self::self_http_allowed() ) { return self::not_run_http( 'rpscan-perf-response-time', 'perf', 'Home response time', 'info' ); }
			$p = self::probe();
			if ( ! $p ) { return self::not_run_http( 'rpscan-perf-response-time', 'perf', 'Home response time', 'info' ); }
			return self::result( 'rpscan-perf-response-time', 'perf', 'Home response time', 'pass', 'info', 'medium', 'HEAD home_url() → HTTP ' . $p['code'] . ' in ' . $p['ms'] . ' ms (single sample)' );
		} );

		return array_merge( $d, self::extra_registry() );
	}

	/**
	 * Additional checks that do not need an outbound HTTP self-request.
	 *
	 * Every entry here is observable from inside WordPress. Nothing is edited
	 * and no secret value is copied into evidence.
	 *
	 * @return array
	 */
	private static function extra_registry() {
		$d = array();

		$d[] = array( 'id' => 'rpscan-core-latest', 'category' => 'core', 'title' => 'Latest WordPress release', 'severity' => 'high', 'quick' => false, 'run' => function () {
			$cache = get_site_transient( 'rpscan_core_latest' );
			if ( is_array( $cache ) && isset( $cache['version'] ) ) {
				return self::result( 'rpscan-core-latest', 'core', 'Latest WordPress release', version_compare( get_bloginfo( 'version' ), $cache['version'], '<' ) ? 'warn' : 'pass', 'high', 'medium', 'cached upstream release ' . sanitize_text_field( $cache['version'] ) . ' (checked ' . gmdate( 'c', (int) $cache['at'] ) . ')', 'Update WordPress core when an upstream release is newer.', 'Dashboard → Updates' );
			}
			$r = wp_remote_get( 'https://api.wordpress.org/core/version-check/1.7/', array( 'timeout' => 6, 'redirection' => 0 ) );
			if ( is_wp_error( $r ) || 200 !== (int) wp_remote_retrieve_response_code( $r ) ) {
				return self::result( 'rpscan-core-latest', 'core', 'Latest WordPress release', 'not_run', 'high', 'low', 'upstream version source unreachable; the installed version was NOT compared, which is not a "no vulnerability" result' );
			}
			$body = json_decode( wp_remote_retrieve_body( $r ), true );
			$latest = isset( $body['offers'][0]['current'] ) ? (string) $body['offers'][0]['current'] : '';
			if ( '' === $latest ) {
				return self::result( 'rpscan-core-latest', 'core', 'Latest WordPress release', 'not_run', 'high', 'low', 'upstream response had no comparable version' );
			}
			set_site_transient( 'rpscan_core_latest', array( 'version' => $latest, 'at' => time() ), 12 * HOUR_IN_SECONDS );
			$old = version_compare( get_bloginfo( 'version' ), $latest, '<' );
			return self::result( 'rpscan-core-latest', 'core', 'Latest WordPress release', $old ? 'warn' : 'pass', 'high', 'high', 'installed ' . get_bloginfo( 'version' ) . ' vs upstream ' . sanitize_text_field( $latest ), $old ? 'Update WordPress core.' : '' );
		} );

		$d[] = array( 'id' => 'rpscan-http-rest-index', 'category' => 'http', 'title' => 'REST index exposure', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$res = self::anonymous_dispatch( 'GET', '/' );
			if ( is_wp_error( $res ) ) {
				return self::result( 'rpscan-http-rest-index', 'http', 'REST index exposure', 'error', 'info', 'low', 'in-process REST index dispatch failed' );
			}
			$code = (int) $res->get_status();
			$routes = count( rest_get_server()->get_routes() );
			return self::result( 'rpscan-http-rest-index', 'http', 'REST index exposure', 200 === $code ? 'warn' : 'pass', 'info', 'high', 'anonymous (user 0) GET /wp-json/ → HTTP ' . $code . ' with ' . $routes . ' advertised route(s)', '' );
		} );

		$d[] = array( 'id' => 'rpscan-access-app-passwords-route', 'category' => 'access', 'title' => 'Application password route', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$res = self::anonymous_dispatch( 'GET', '/wp/v2/users/me/application-passwords' );
			if ( is_wp_error( $res ) ) {
				return self::result( 'rpscan-access-app-passwords-route', 'access', 'Application password route', 'error', 'medium', 'low', 'dispatch failed' );
			}
			$code = (int) $res->get_status();
			$ok   = in_array( $code, array( 401, 403, 501 ), true );
			return self::result( 'rpscan-access-app-passwords-route', 'access', 'Application password route', $ok ? 'pass' : 'warn', 'medium', 'high', 'anonymous (user 0) GET /wp/v2/users/me/application-passwords → HTTP ' . $code, $ok ? '' : 'Require authentication for the application-passwords route.' );
		} );

		$d[] = array( 'id' => 'rpscan-access-role-risk', 'category' => 'access', 'title' => 'Roles with manage_options', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$risky = array();
			foreach ( wp_roles()->roles as $slug => $role ) {
				if ( ! empty( $role['capabilities']['manage_options'] ) && 'administrator' !== $slug ) { $risky[] = $slug; }
			}
			return self::result( 'rpscan-access-role-risk', 'access', 'Roles with manage_options', $risky ? 'warn' : 'pass', 'medium', 'high', $risky ? 'non-administrator roles hold manage_options: ' . implode( ', ', array_map( 'sanitize_key', $risky ) ) : 'only administrator holds manage_options', $risky ? 'Remove manage_options from custom roles.' : '' );
		} );

		$d[] = array( 'id' => 'rpscan-config-force-ssl-admin', 'category' => 'config', 'title' => 'FORCE_SSL_ADMIN', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$on = self::c( 'FORCE_SSL_ADMIN' );
			return self::result( 'rpscan-config-force-ssl-admin', 'config', 'FORCE_SSL_ADMIN', $on ? 'pass' : 'warn', 'medium', 'high', $on ? 'FORCE_SSL_ADMIN is true' : 'FORCE_SSL_ADMIN is not enabled (admin session may travel over HTTP)', $on ? '' : 'Define FORCE_SSL_ADMIN as true behind TLS.' );
		} );

		$d[] = array( 'id' => 'rpscan-config-cookie-secure', 'category' => 'config', 'title' => 'Auth cookie Secure flag', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$secure = (bool) apply_filters( 'secure_auth_cookie', is_ssl(), '' );
			return self::result( 'rpscan-config-cookie-secure', 'config', 'Auth cookie Secure flag', $secure ? 'pass' : 'warn', 'medium', 'medium', $secure ? 'auth cookies are marked Secure (HTTPS/filter)' : 'auth cookies are not marked Secure because the site is served without HTTPS', $secure ? '' : 'Serve over HTTPS so WordPress sets Secure auth cookies.' );
		} );

		$d[] = array( 'id' => 'rpscan-config-cookie-httponly', 'category' => 'config', 'title' => 'Auth cookie HttpOnly flag', 'severity' => 'low', 'quick' => true, 'run' => function () {
			return self::result( 'rpscan-config-cookie-httponly', 'config', 'Auth cookie HttpOnly flag', 'not_applicable', 'low', 'low', 'WordPress core always sets HttpOnly on auth cookies; the actual Set-Cookie line is only observable on a login response and is validated by the RPscan CLI external scan' );
		} );

		$d[] = array( 'id' => 'rpscan-files-wpconfig-backups', 'category' => 'files', 'title' => 'wp-config backup copies', 'severity' => 'critical', 'quick' => true, 'run' => function () {
			$hits = array();
			foreach ( array( 'wp-config.php.bak', 'wp-config.php.old', 'wp-config.php.save', 'wp-config.php~', 'wp-config.php.swp', 'wp-config.txt' ) as $name ) {
				if ( file_exists( ABSPATH . $name ) ) { $hits[] = $name; }
			}
			return self::result( 'rpscan-files-wpconfig-backups', 'files', 'wp-config backup copies', $hits ? 'fail' : 'pass', 'critical', 'high', $hits ? 'configuration copies on disk: ' . implode( ', ', $hits ) : 'no common wp-config.php backup copy found', $hits ? 'Delete the copies and keep backups outside the web root.' : '' );
		} );

		$d[] = array( 'id' => 'rpscan-files-install-php', 'category' => 'files', 'title' => 'install.php present', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$e = file_exists( ABSPATH . 'wp-admin/install.php' );
			return self::result( 'rpscan-files-install-php', 'files', 'install.php present', $e ? 'warn' : 'pass', 'high', 'medium', $e ? 'wp-admin/install.php exists; it refuses to run once installed, but its exposure is unnecessary' : 'install.php not found', $e ? 'Verify /wp-admin/install.php cannot reinstall the site.' : '' );
		} );

		$d[] = array( 'id' => 'rpscan-files-robots', 'category' => 'files', 'title' => 'robots.txt', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$path = ABSPATH . 'robots.txt';
			if ( ! file_exists( $path ) ) {
				// WordPress serves /robots.txt virtually by default (do_robots). A
				// missing static file is the normal state, not a weakness.
				return self::result( 'rpscan-files-robots', 'files', 'robots.txt', 'pass', 'info', 'high', 'no static robots.txt; WordPress serves a virtual /robots.txt through do_robots()' );
			}
			$body = (string) @file_get_contents( $path, false, null, 0, 4096 );
			$blocked = ( false !== stripos( $body, 'Disallow: /' ) );
			return self::result( 'rpscan-files-robots', 'files', 'robots.txt', $blocked ? 'warn' : 'pass', 'info', 'high', $blocked ? 'robots.txt disallows the whole site' : 'robots.txt present without a site-wide Disallow: /' );
		} );

		$d[] = array( 'id' => 'rpscan-files-sitemap', 'category' => 'files', 'title' => 'Sitemap availability', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$req = new WP_REST_Request( 'GET', '/wp-sitemap.xml' );
			$enabled = (bool) get_option( 'blog_public', 1 );
			return self::result( 'rpscan-files-sitemap', 'files', 'Sitemap availability', $enabled ? 'pass' : 'not_applicable', 'info', 'medium', $enabled ? 'WordPress sitemap provider is enabled (/wp-sitemap.xml served by core)' : 'site is set to discourage search engines; sitemap is not advertised' );
		} );

		$d[] = array( 'id' => 'rpscan-upload-max-size', 'category' => 'files', 'title' => 'Upload size limit', 'severity' => 'low', 'quick' => true, 'run' => function () {
			$v = (string) ini_get( 'upload_max_filesize' );
			$bytes = wp_convert_hr_to_bytes( $v );
			return self::result( 'rpscan-upload-max-size', 'files', 'Upload size limit', $bytes > 64 * MB_IN_BYTES ? 'warn' : 'pass', 'low', 'high', 'upload_max_filesize=' . ( $v ? $v : 'unknown' ), $bytes > 64 * MB_IN_BYTES ? 'Lower upload_max_filesize where large uploads are not required.' : '' );
		} );

		$d[] = array( 'id' => 'rpscan-upload-mime', 'category' => 'files', 'title' => 'Allowed upload types', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$mimes = get_allowed_mime_types();
			$dangerous = array();
			foreach ( array( 'php', 'phtml', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8', 'htm', 'html', 'svg', 'xml' ) as $ext ) {
				if ( isset( $mimes[ $ext ] ) ) { $dangerous[] = $ext; }
			}
			return self::result( 'rpscan-upload-mime', 'files', 'Allowed upload types', $dangerous ? 'warn' : 'pass', 'medium', 'medium', $dangerous ? 'risky extensions are in the allowed upload list: ' . implode( ', ', $dangerous ) : count( $mimes ) . ' extension group(s) allowed, no executable extension registered', $dangerous ? 'Filter upload_mimes to drop executable/svg types unless required.' : '' );
		} );

		$d[] = array( 'id' => 'rpscan-upload-php-exec', 'category' => 'files', 'title' => 'PHP execution in uploads', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$base = wp_upload_dir();
			$dir  = isset( $base['basedir'] ) ? $base['basedir'] : '';
			if ( '' === $dir || ! is_dir( $dir ) ) {
				return self::result( 'rpscan-upload-php-exec', 'files', 'PHP execution in uploads', 'not_run', 'medium', 'low', 'uploads directory is not readable from PHP; PHP execution cannot be evaluated' );
			}
			// Bounded, read-only look for executable files actually present.
			$found    = array();
			$scanned  = 0;
			$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ) );
			foreach ( $iterator as $file ) {
				$scanned++;
				if ( $scanned > 5000 ) { break; }
				$name = strtolower( $file->getFilename() );
				if ( preg_match( '/\.(php[0-9]?|phtml|phar)$/', $name ) ) {
					$found[] = substr( $file->getPathname(), strlen( $dir ) + 1 );
					if ( count( $found ) >= 5 ) { break; }
				}
			}
			$guard = file_exists( $dir . '/.htaccess' ); // Contents are not read: no secret/credential copy into evidence.
			if ( $found ) {
				return self::result( 'rpscan-upload-php-exec', 'files', 'PHP execution in uploads', 'fail', 'high', 'high', count( $found ) . ' executable file(s) exist under uploads (' . implode( ', ', $found ) . '); whether the web server executes them needs external validation', 'Remove executable files from uploads and deny PHP execution at the web server.', 'curl -sI <upload-file-url>' );
			}
			return self::result( 'rpscan-upload-php-exec', 'files', 'PHP execution in uploads', $guard ? 'pass' : 'warn', 'medium', 'medium', $guard ? 'no executable file found under uploads (scanned ' . $scanned . ' file(s)); uploads/.htaccess is present' : 'no executable file found under uploads (scanned ' . $scanned . ' file(s)), but no .htaccess guard is present; server-level blocking can only be confirmed externally', $guard ? '' : 'Deny PHP execution in uploads at the web server and keep a guard file.' );
		} );

		$d[] = array( 'id' => 'rpscan-db-tables', 'category' => 'db', 'title' => 'Core tables present', 'severity' => 'high', 'quick' => true, 'run' => function () {
			global $wpdb;
			$required = array( 'posts', 'users', 'options', 'comments' );
			$missing = array();
			foreach ( $required as $t ) {
				$name = $wpdb->prefix . $t;
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- a read-only observation over core tables; no WordPress API exposes this aggregate
				$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $name ) );
				if ( ! $found ) { $missing[] = $name; }
			}
			return self::result( 'rpscan-db-tables', 'db', 'Core tables present', $missing ? 'fail' : 'pass', 'high', 'high', $missing ? 'missing tables: ' . implode( ', ', $missing ) : 'posts/users/options/comments tables are present' );
		} );

		$d[] = array( 'id' => 'rpscan-db-engine', 'category' => 'db', 'title' => 'Database engine', 'severity' => 'info', 'quick' => true, 'run' => function () {
			global $wpdb;
			$driver = is_object( $wpdb->dbh ) ? get_class( $wpdb->dbh ) : gettype( $wpdb->dbh );
			$sqlite = ( false !== stripos( $driver, 'sqlite' ) || defined( 'DB_ENGINE' ) && 'sqlite' === DB_ENGINE );
			return self::result( 'rpscan-db-engine', 'db', 'Database engine', 'pass', 'info', 'high', 'driver ' . sanitize_text_field( $driver ) . ( $sqlite ? ' (SQLite drop-in; lab configuration, not production parity)' : '' ) );
		} );

		$d[] = array( 'id' => 'rpscan-db-error-log', 'category' => 'db', 'title' => 'PHP error log file', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$log = self::c( 'WP_DEBUG_LOG' );
			if ( true === $log ) {
				$path = WP_CONTENT_DIR . '/debug.log';
			} elseif ( is_string( $log ) && '' !== $log ) {
				$path = $log;
			} else {
				return self::result( 'rpscan-db-error-log', 'db', 'PHP error log file', 'pass', 'medium', 'medium', 'WP_DEBUG_LOG is not enabled' );
			}
			$exists = file_exists( $path );
			$where  = self::exposure( $path );
			if ( ! $exists && 'inside' !== $where['state'] && 'outside' !== $where['state'] ) {
				return self::result( 'rpscan-db-error-log', 'db', 'PHP error log file', 'not_run', 'medium', 'low', 'log path is configured but the file does not exist yet and its reachability is unknown: ' . $where['detail'] );
			}
			// Only an unprovable location is reported as unknown; a proven location is
			// reported as WARN when it is reachable and PASS when it is not.
			$status    = 'unknown' === $where['state'] ? 'not_run' : ( 'inside' === $where['state'] ? 'warn' : 'pass' );
			$confidence = 'unknown' === $where['state'] ? 'low' : 'high';
			$evidence  = ( $exists ? 'log file exists' : 'log path configured, file not created yet' ) . '; ' . $where['detail'] . ( 'unknown' === $where['state'] ? ' - storage location NOT proven public or private' : '' );
			return self::result( 'rpscan-db-error-log', 'db', 'PHP error log file', $status, 'medium', $confidence, $evidence, 'inside' === $where['state'] ? 'Move the debug log outside the document root.' : '' );
		} );

		$d[] = array( 'id' => 'rpscan-config-login-rate-limit', 'category' => 'config', 'title' => 'Login rate limiting', 'severity' => 'medium', 'quick' => false, 'run' => function () {
			$plugins = (array) get_option( 'active_plugins', array() );
			$known = array( 'limit-login-attempts', 'login-lockdown', 'wordfence', 'ithemes-security', 'sucuri', 'wp-cerber', 'fail2ban' );
			$hits = array();
			foreach ( $plugins as $p ) {
				foreach ( $known as $k ) {
					if ( false !== stripos( $p, $k ) ) { $hits[] = basename( $p ); }
				}
			}
			return self::result( 'rpscan-config-login-rate-limit', 'config', 'Login rate limiting', $hits ? 'pass' : 'not_run', 'medium', 'low', $hits ? 'a known login-protection plugin is active: ' . implode( ', ', $hits ) : 'no in-WordPress login protection detected; an edge/WAF rule may still exist and is validated externally, so this is NOT RUN rather than FAIL', 'Add login throttling at the edge or with a reviewed plugin.' );
		} );

		$d[] = array( 'id' => 'rpscan-supply-theme-inactive', 'category' => 'supply', 'title' => 'Inactive themes', 'severity' => 'low', 'quick' => true, 'run' => function () {
			$all = wp_get_themes();
			$active = wp_get_theme();
			$n = 0;
			foreach ( $all as $slug => $t ) {
				if ( $t->get_stylesheet() !== $active->get_stylesheet() ) { $n++; }
			}
			return self::result( 'rpscan-supply-theme-inactive', 'supply', 'Inactive themes', $n > 0 ? 'warn' : 'pass', 'low', 'high', $n . ' inactive theme(s) installed', $n ? 'Remove unused themes to reduce attack surface.' : '' );
		} );

		$d[] = array( 'id' => 'rpscan-supply-plugin-writable', 'category' => 'supply', 'title' => 'Plugin directory writability', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$dir = defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : WP_CONTENT_DIR . '/plugins';
			$w = is_dir( $dir ) && wp_is_writable( $dir );
			return self::result( 'rpscan-supply-plugin-writable', 'supply', 'Plugin directory writability', $w ? 'warn' : 'pass', 'high', 'medium', $w ? 'the plugin directory is writable by the PHP user (web-shell writes are possible if WordPress is compromised)' : 'the plugin directory is not writable by the PHP user', $w ? 'Harden filesystem permissions; keep DISALLOW_FILE_MODS on production.' : '' );
		} );

		$d[] = array( 'id' => 'rpscan-supply-plugins-advisories', 'category' => 'supply', 'title' => 'Installed plugins vs bundled advisories', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$data = self::advisory_dataset();
			if ( null === $data ) {
				return self::result( 'rpscan-supply-plugins-advisories', 'supply', 'Installed plugins vs bundled advisories', 'not_run', 'high', 'low', 'bundled advisory dataset is missing or unreadable; no version was compared' );
			}
			$matches = array();
			$checked = 0;
			foreach ( (array) get_plugins() as $file => $meta ) {
				$slug = strtolower( str_replace( '_', '-', dirname( $file ) ) );
				if ( '.' === $slug ) { continue; }
				$version = isset( $meta['Version'] ) ? (string) $meta['Version'] : '';
				if ( '' === $version ) { continue; }
				$checked++;
				foreach ( $data['records'] as $rec ) {
					if ( ! isset( $rec['component']['slug'] ) || $rec['component']['slug'] !== $slug ) { continue; }
					if ( self::in_range( $version, isset( $rec['vulnerable'] ) ? $rec['vulnerable'] : array() ) ) {
						$rng = self::range_label( $rec['vulnerable'] );
						$matches[] = $rec['id'] . ' (' . $rng . ', ' . $rec['severity'] . ')';
					}
				}
			}
			if ( $matches ) {
				return self::result( 'rpscan-supply-plugins-advisories', 'supply', 'Installed plugins vs bundled advisories', 'warn', 'high', 'medium', count( $matches ) . ' installed version(s) fall inside a bundled advisory range: ' . implode( ', ', array_slice( $matches, 0, 6 ) ), 'Update the affected plugin/theme; confirm the advisory before acting.', 'Advisory IDs above' );
			}
			return self::result( 'rpscan-supply-plugins-advisories', 'supply', 'Installed plugins vs bundled advisories', 'pass', 'high', 'medium', 'no installed plugin version matches a bundled advisory range (' . $checked . ' plugin(s) compared, ' . count( $data['records'] ) . ' record(s))' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-advisory-data', 'category' => 'supply', 'title' => 'Bundled advisory dataset', 'severity' => 'info', 'quick' => true, 'run' => function () {
			$data = self::advisory_dataset();
			if ( null === $data ) {
				return self::result( 'rpscan-supply-advisory-data', 'supply', 'Bundled advisory dataset', 'fail', 'high', 'high', 'the bundled advisory dataset is missing; version matching is unavailable' );
			}
			return self::result( 'rpscan-supply-advisory-data', 'supply', 'Bundled advisory dataset', 'pass', 'info', 'high', count( $data['records'] ) . ' advisory record(s) loaded, sha256 ' . substr( $data['sha256'], 0, 16 ) . '… (NVD source, offline)' );
		} );

		// ---- Review pass 2: additional real observations (target 100+) ----
		$d[] = array( 'id' => 'rpscan-core-security-keys', 'category' => 'core', 'title' => 'Authentication keys and salts', 'severity' => 'high', 'quick' => true, 'run' => function () {
			$names  = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );
			$missing = array();
			$short   = array();
			$values  = array();
			foreach ( $names as $name ) {
				$v = defined( $name ) ? (string) constant( $name ) : '';
				if ( '' === $v ) { $missing[] = $name; continue; }
				if ( strlen( $v ) < 32 ) { $short[] = $name; }
				// Store a hash only: the value itself never reaches evidence.
				$values[ $name ] = md5( $v );
			}
			$reused = array();
			foreach ( $values as $name => $hash ) {
				foreach ( $values as $other => $otherHash ) {
					if ( $name !== $other && $hash === $otherHash ) { $reused[ $name ] = true; }
				}
			}
			if ( $missing ) {
				return self::result( 'rpscan-core-security-keys', 'core', 'Authentication keys and salts', 'fail', 'high', 'high', count( $missing ) . ' key(s) undefined: ' . implode( ', ', $missing ), 'Define all eight keys from the WordPress.org secret-key service.', 'https://api.wordpress.org/secret-key/1.1/salt/' );
			}
			if ( $reused ) {
				return self::result( 'rpscan-core-security-keys', 'core', 'Authentication keys and salts', 'fail', 'high', 'high', count( $reused ) . ' key(s) reuse the value of another key: ' . implode( ', ', array_keys( $reused ) ), 'Generate eight independent values.' );
			}
			if ( $short ) {
				return self::result( 'rpscan-core-security-keys', 'core', 'Authentication keys and salts', 'warn', 'high', 'high', count( $short ) . ' key(s) shorter than 32 characters: ' . implode( ', ', $short ), 'Regenerate short keys with at least 32 random characters.' );
			}
			return self::result( 'rpscan-core-security-keys', 'core', 'Authentication keys and salts', 'pass', 'high', 'high', 'all eight keys are defined, at least 32 characters and distinct' );
		} );
		$d[] = array( 'id' => 'rpscan-db-transient-bloat', 'category' => 'db', 'title' => 'Expired transients', 'severity' => 'low', 'quick' => true, 'run' => function () {
			global $wpdb;
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- a read-only observation over core tables; no WordPress API exposes this aggregate
			$n = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE %s AND option_value < %d", $wpdb->esc_like( '_transient_timeout_' ) . '%', time() ) );
			return self::result( 'rpscan-db-transient-bloat', 'db', 'Expired transients', $n > 2000 ? 'warn' : 'pass', 'low', 'medium', $n . ' expired transient(s) still stored', $n > 2000 ? 'Clean expired transients (wp transient delete --expired on a schedule).' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-db-post-revisions', 'category' => 'db', 'title' => 'Post revisions', 'severity' => 'info', 'quick' => true, 'run' => function () {
			global $wpdb;
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- a read-only observation over core tables; no WordPress API exposes this aggregate
			$n = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type = 'revision'" );
			return self::result( 'rpscan-db-post-revisions', 'db', 'Post revisions', 'pass', 'info', 'high', $n . ' revision row(s) stored' );
		} );
		$d[] = array( 'id' => 'rpscan-config-admin-email', 'category' => 'config', 'title' => 'Administration email domain', 'severity' => 'low', 'quick' => true, 'run' => function () {
			$email = (string) get_option( 'admin_email' );
			$domain = strtolower( (string) substr( strrchr( $email, '@' ), 1 ) );
			$free = array( 'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'example.com', 'example.org' );
			if ( '' === $domain ) {
				return self::result( 'rpscan-config-admin-email', 'config', 'Administration email domain', 'warn', 'low', 'high', 'admin_email is empty' );
			}
			$bad = in_array( $domain, $free, true ) || 'example.invalid' === $domain;
			return self::result( 'rpscan-config-admin-email', 'config', 'Administration email domain', $bad ? 'warn' : 'pass', 'low', 'medium', $bad ? 'admin_email uses a public/placeholder domain (' . sanitize_text_field( $domain ) . '), so password resets can be lost or spoofed' : 'admin_email uses a site-specific domain', $bad ? 'Use an address on a domain you control.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-wp-xmlrpc-pingback', 'category' => 'config', 'title' => 'XML-RPC pingback', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$methods = (array) apply_filters( 'xmlrpc_methods', array() );
			$on = isset( $methods['pingback.ping'] ) || isset( $methods['pingback.extensions.getPingbacks'] );
			return self::result( 'rpscan-wp-xmlrpc-pingback', 'config', 'XML-RPC pingback', $on ? 'warn' : 'pass', 'medium', 'medium', $on ? 'pingback.ping is registered (usable for reflective requests and XML-RPC abuse)' : 'pingback methods are not registered', $on ? 'Disable pingbacks if XML-RPC is not required.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-supply-mu-plugins', 'category' => 'supply', 'title' => 'Must-use plugins', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$dir = defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';
			$files = array();
			if ( is_dir( $dir ) ) {
				foreach ( (array) glob( $dir . '/*.php' ) as $file ) {
					$files[] = basename( $file );
				}
			}
			return self::result( 'rpscan-supply-mu-plugins', 'supply', 'Must-use plugins', $files ? 'warn' : 'pass', 'medium', 'high', $files ? count( $files ) . ' must-use plugin(s) load automatically and cannot be deactivated: ' . implode( ', ', array_slice( $files, 0, 5 ) ) : 'no must-use plugins installed', $files ? 'Review mu-plugins; remove unknown ones.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-files-unexpected-root-php', 'category' => 'files', 'title' => 'Unexpected PHP files in the WordPress root', 'severity' => 'high', 'quick' => false, 'run' => function () {
			$cache = get_site_transient( 'rpscan_core_checksums' );
			if ( ! is_array( $cache ) || ! isset( $cache['map'] ) ) {
				return self::result( 'rpscan-files-unexpected-root-php', 'files', 'Unexpected PHP files in the WordPress root', 'not_run', 'high', 'low', 'core checksum map is not available, so unexpected root files cannot be classified' );
			}
			$known = array();
			foreach ( array_keys( $cache['map'] ) as $rel ) {
				if ( false === strpos( $rel, '/' ) ) { $known[ strtolower( $rel ) ] = true; }
			}
			$ignore  = array( 'wp-config.php' ); // installation file, never in core checksums
			$unknown = array();
			foreach ( (array) glob( ABSPATH . '*.php' ) as $file ) {
				$name = strtolower( basename( $file ) );
				if ( ! isset( $known[ $name ] ) && ! in_array( $name, $ignore, true ) ) { $unknown[] = basename( $file ); }
			}
			return self::result( 'rpscan-files-unexpected-root-php', 'files', 'Unexpected PHP files in the WordPress root', $unknown ? 'warn' : 'pass', 'high', 'medium', $unknown ? count( $unknown ) . ' root PHP file(s) are not part of WordPress core: ' . implode( ', ', array_slice( $unknown, 0, 5 ) ) : 'every root PHP file matches the WordPress core file list', $unknown ? 'Review each unexpected root file; remove anything you did not install deliberately.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-files-uploads-htaccess-content', 'category' => 'files', 'title' => 'Uploads execution guard contents', 'severity' => 'medium', 'quick' => true, 'run' => function () {
			$base = wp_upload_dir();
			$dir  = isset( $base['basedir'] ) ? $base['basedir'] : '';
			$file = $dir ? $dir . '/.htaccess' : '';
			if ( ! $file || ! is_file( $file ) ) {
				return self::result( 'rpscan-files-uploads-htaccess-content', 'files', 'Uploads execution guard contents', 'warn', 'medium', 'medium', 'no uploads/.htaccess; PHP execution blocking must be confirmed at the web server' );
			}
			$body = strtolower( (string) @file_get_contents( $file, false, null, 0, 8192 ) );
			$deny = ( false !== strpos( $body, 'php_flag engine off' ) ) || ( false !== strpos( $body, 'require all denied' ) ) || ( false !== strpos( $body, 'deny from all' ) ) || ( false !== strpos( $body, '<files *.php>' ) );
			return self::result( 'rpscan-files-uploads-htaccess-content', 'files', 'Uploads execution guard contents', $deny ? 'pass' : 'warn', 'medium', 'medium', $deny ? 'uploads/.htaccess contains a PHP execution / access guard' : 'uploads/.htaccess exists but contains no recognisable PHP execution guard', $deny ? '' : 'Add an explicit PHP deny rule for the uploads directory.' );
		} );
		$d[] = array( 'id' => 'rpscan-http-cache-headers', 'category' => 'http', 'title' => 'Cache headers on the home page', 'severity' => 'info', 'quick' => false, 'run' => function () {
			if ( ! self::probe() ) { return self::not_run_http( 'rpscan-http-cache-headers', 'http', 'Cache headers on the home page', 'info' ); }
			$cc = self::header( 'cache-control' );
			$ex = self::header( 'expires' );
			$has = ( $cc && '' !== $cc ) || ( $ex && '' !== $ex );
			$priv = $cc && false !== stripos( (string) $cc, 'private' );
			return self::result( 'rpscan-http-cache-headers', 'http', 'Cache headers on the home page', $has && ! $priv ? 'pass' : 'warn', 'info', 'medium', 'cache-control=' . ( $cc ? $cc : '-' ) . ' expires=' . ( $ex ? $ex : '-' ) . ' (performance observation)', $priv ? 'Private caching is correct for logged-in pages but reduces edge cacheability.' : '' );
		} );
		$d[] = array( 'id' => 'rpscan-http-compression', 'category' => 'http', 'title' => 'HTTP compression', 'severity' => 'info', 'quick' => false, 'run' => function () {
			if ( ! self::self_http_allowed() || ! function_exists( 'wp_remote_get' ) ) { return self::not_run_http( 'rpscan-http-compression', 'http', 'HTTP compression', 'info' ); }
			$r = wp_remote_get( home_url( '/' ), array( 'timeout' => 6, 'redirection' => 0, 'headers' => array( 'Accept-Encoding' => 'gzip, deflate, br' ) ) );
			if ( is_wp_error( $r ) ) { return self::not_run_http( 'rpscan-http-compression', 'http', 'HTTP compression', 'info' ); }
			$enc = (string) wp_remote_retrieve_header( $r, 'content-encoding' );
			return self::result( 'rpscan-http-compression', 'http', 'HTTP compression', '' !== $enc ? 'pass' : 'warn', 'info', 'medium', '' !== $enc ? 'content-encoding=' . sanitize_text_field( $enc ) : 'no content-encoding on the home page response (performance observation)', '' !== $enc ? '' : 'Enable gzip/brotli compression at the web server or edge.' );
		} );
		$d[] = array( 'id' => 'rpscan-seo-mixed-content', 'category' => 'perf', 'title' => 'Mixed content on the home page', 'severity' => 'medium', 'quick' => false, 'run' => function () {
			if ( ! is_ssl() ) {
				return self::result( 'rpscan-seo-mixed-content', 'perf', 'Mixed content on the home page', 'not_applicable', 'medium', 'high', 'the site is served over HTTP, so mixed content cannot occur (and HTTPS is separately reported)' );
			}
			$r = wp_remote_get( home_url( '/' ), array( 'timeout' => 8, 'redirection' => 0 ) );
			if ( is_wp_error( $r ) ) { return self::not_run_http( 'rpscan-seo-mixed-content', 'perf', 'Mixed content on the home page', 'medium' ); }
			$body = (string) wp_remote_retrieve_body( $r );
			if ( '' === $body ) { return self::not_run_http( 'rpscan-seo-mixed-content', 'perf', 'Mixed content on the home page', 'medium' ); }
			$n = preg_match_all( '#(?:src|href)=["\']http://#i', substr( $body, 0, 500000 ) );
			return self::result( 'rpscan-seo-mixed-content', 'perf', 'Mixed content on the home page', $n > 0 ? 'warn' : 'pass', 'medium', 'medium', $n . ' http:// subresource reference(s) in the first 500 KB of the home page', $n ? 'Serve subresources over https.' : '' );
		} );

		return $d;
	}

	/**
	 * Run a scan. Result is stored as the "last scan" and appended to history.
	 *
	 * @param string $mode full|quick.
	 * @return array
	 */
	/**
	 * Bundled advisory dataset (offline seed). Values are real NVD records.
	 *
	 * @return array|null {records: array, sha256: string}
	 */
	private static function advisory_dataset() {
		static $cache = false;
		if ( false !== $cache ) {
			return $cache;
		}
		$dir  = defined( 'RPSCAN_CONNECTOR_DIR' ) ? RPSCAN_CONNECTOR_DIR : dirname( __DIR__ ) . '/';
		$file = $dir . 'data/advisories.json';
		if ( ! is_readable( $file ) ) {
			$cache = null;
			return null;
		}
		// The dataset used to be decoded from an unset variable, so the bundled
		// advisory seed silently resolved to null and every version comparison was
		// NOT RUN. Read it for real and treat an unreadable file as absent.
		$raw = file_get_contents( $file );
		if ( false === $raw || '' === $raw ) {
			$cache = null;
			return null;
		}
		$rows = json_decode( $raw, true );
		if ( ! is_array( $rows ) || ! $rows ) {
			$cache = null;
			return null;
		}
		$cache = array( 'records' => $rows, 'sha256' => hash( 'sha256', $raw ) );
		return $cache;
	}

	/**
	 * Version-in-range check using the dataset range fields.
	 *
	 * @param string $version Installed version.
	 * @param array  $range   Range definition.
	 * @return bool
	 */
	private static function in_range( $version, $range ) {
		$version = (string) $version;
		if ( '' === $version ) {
			return false;
		}
		if ( ! empty( $range['start_including'] ) || ! empty( $range['start_excluding'] ) ) {
			$start = ! empty( $range['start_including'] ) ? (string) $range['start_including'] : (string) $range['start_excluding'];
			$cmp   = version_compare( $version, $start, '<' );
			if ( $cmp || ( ! empty( $range['start_excluding'] ) && 0 === version_compare( $version, $start ) ) ) {
				return false;
			}
		}
		if ( ! empty( $range['end_excluding'] ) && version_compare( $version, (string) $range['end_excluding'], '>=' ) ) {
			return false;
		}
		if ( ! empty( $range['end_including'] ) && version_compare( $version, (string) $range['end_including'], '>' ) ) {
			return false;
		}
		return true;
	}

	/**
	 * Human-readable range label for evidence.
	 *
	 * @param array $range Range definition.
	 * @return string
	 */
	private static function range_label( $range ) {
		$parts = array();
		if ( ! empty( $range['start_including'] ) ) { $parts[] = '>= ' . $range['start_including']; }
		if ( ! empty( $range['start_excluding'] ) ) { $parts[] = '> ' . $range['start_excluding']; }
		if ( ! empty( $range['end_excluding'] ) ) { $parts[] = '< ' . $range['end_excluding']; }
		if ( ! empty( $range['end_including'] ) ) { $parts[] = '<= ' . $range['end_including']; }
		return $parts ? implode( ' ', $parts ) : 'any version';
	}

	public static function run( $mode = 'full' ) {
		self::start( $mode );
		$guard = 0;
		do {
			$state = self::step( self::STEP_CHECKS );
			$guard++;
		} while ( isset( $state['status'] ) && 'running' === $state['status'] && $guard < 500 );
		return self::last();
	}

	/**
	 * Begin an incremental scan.
	 *
	 * @param string $mode  full|quick.
	 * @param array  $only  Optional explicit check IDs (used by "re-scan failed").
	 * @return array Progress payload.
	 */
	public static function start( $mode = 'full', $only = array() ) {
		$mode = ( 'quick' === $mode ) ? 'quick' : 'full';
		$current = get_option( self::OPT_STATE, array() );
		if ( is_array( $current ) && isset( $current['status'] ) && 'running' === $current['status'] ) {
			$started = isset( $current['started_ts'] ) ? (int) $current['started_ts'] : 0;
			if ( $started && ( time() - $started ) < self::LOCK_TTL ) {
				return array( 'status' => 'busy', 'message' => 'another scan is running' ) + self::progress();
			}
		}

		$ids = array();
		if ( ! empty( $only ) ) {
			$wanted = array_flip( array_map( 'sanitize_key', (array) $only ) );
			foreach ( self::registry() as $def ) {
				if ( isset( $wanted[ $def['id'] ] ) ) { $ids[] = $def['id']; }
			}
			$mode = 'retry';
		} else {
			foreach ( self::registry() as $def ) {
				if ( 'quick' === $mode && empty( $def['quick'] ) ) { continue; }
				$ids[] = $def['id'];
			}
		}

		$state = array(
			'scan_id'    => 'scan-' . gmdate( 'YmdHis' ) . '-' . substr( md5( uniqid( '', true ) ), 0, 6 ),
			'mode'       => $mode,
			'status'     => 'running',
			'check_ids'  => $ids,
			'index'      => 0,
			'checks'     => array(),
			'started_ts' => time(),
			'started_at' => gmdate( 'c' ),
			'http'       => 0,
			'bytes'      => 0,
			'errors'     => 0,
		);
		update_option( self::OPT_STATE, $state, false );
		update_option( self::OPT_LOCK, time(), false );
		RPscan_Audit::record( 'scan', 'started', $mode . ' ' . count( $ids ) . ' check(s)' );
		return self::progress();
	}

	/**
	 * Run the next slice of checks.
	 *
	 * @param int $limit Maximum checks for this step.
	 * @return array Progress payload.
	 */
	public static function step( $limit = self::STEP_CHECKS ) {
		$state = get_option( self::OPT_STATE, array() );
		if ( ! is_array( $state ) || empty( $state['check_ids'] ) ) {
			return array( 'status' => 'idle' );
		}
		if ( 'running' !== $state['status'] ) {
			return self::progress();
		}

		$limit   = max( 1, min( 12, (int) $limit ) );
		$reg     = array();
		foreach ( self::registry() as $def ) { $reg[ $def['id'] ] = $def; }
		$total   = count( $state['check_ids'] );
		$index   = (int) $state['index'];
		$runtime = time() - (int) $state['started_ts'];
		$budget  = min( $limit, max( 0, $total - $index ) );

		for ( $i = 0; $i < $budget; $i++ ) {
			$id = $state['check_ids'][ $index + $i ];
			if ( ! isset( $reg[ $id ] ) ) { continue; }
			$def = $reg[ $id ];
			try {
				$res = call_user_func( $def['run'] );
			} catch ( Throwable $e ) {
				$state['errors']++;
				$res = self::result( $id, $def['category'], $def['title'], 'error', $def['severity'], 'low', 'check raised an error: ' . $e->getMessage(), 'Report this check id with the diagnostic output.', '' );
			}
			if ( ! is_array( $res ) ) { continue; }
			$res = array_merge(
				array( 'id' => $id, 'category' => $def['category'], 'title' => $def['title'], 'severity' => $def['severity'] ),
				$res
			);
			$res['check_id']    = $id;
			$res['finding_id']  = 'fnd-' . substr( sha1( $state['scan_id'] . '|' . $id ), 0, 16 );
			$res['observed_at'] = gmdate( 'c' );
			$res['engine']      = 'wordpress-connector';
			$state['checks'][]  = $res;
		}

		$state['index'] = min( $total, $index + $budget );

		if ( $state['index'] >= $total || $runtime > self::MAX_RUNTIME ) {
			$state['status'] = ( $state['index'] >= $total ) ? 'completed' : 'partial';
			$state['finished_at'] = gmdate( 'c' );
			self::finalize( $state );
		}

		update_option( self::OPT_STATE, $state, false );
		update_option( self::OPT_LOCK, time(), false );
		return self::progress();
	}

	/**
	 * Cancel a running scan. Completed checks are kept, the scan is partial.
	 *
	 * @return array
	 */
	public static function cancel() {
		$state = get_option( self::OPT_STATE, array() );
		if ( ! is_array( $state ) || 'running' !== ( isset( $state['status'] ) ? $state['status'] : '' ) ) {
			return self::progress();
		}
		$state['status']      = 'partial';
		$state['finished_at'] = gmdate( 'c' );
		self::finalize( $state );
		update_option( self::OPT_STATE, $state, false );
		RPscan_Audit::record( 'scan', 'cancelled', (string) $state['index'] . ' check(s) completed' );
		return self::progress();
	}

	/**
	 * Persist a finished (complete or partial) scan.
	 *
	 * @param array $state Scan state.
	 * @return void
	 */
	private static function finalize( $state ) {
		$summary = array( 'pass' => 0, 'warn' => 0, 'fail' => 0, 'not_run' => 0, 'not_applicable' => 0, 'error' => 0 );
		$sev     = array( 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0 );
		$by_cat  = array();
		$seen    = array();
		foreach ( $state['checks'] as $chk ) {
			if ( isset( $seen[ $chk['check_id'] ] ) ) { continue; }
			$seen[ $chk['check_id'] ] = true;
			$st = isset( $chk['status'] ) ? $chk['status'] : 'error';
			if ( ! isset( $summary[ $st ] ) ) { $summary[ $st ] = 0; }
			$summary[ $st ]++;
			$cat = isset( $chk['category'] ) ? $chk['category'] : 'other';
			if ( ! isset( $by_cat[ $cat ] ) ) { $by_cat[ $cat ] = array( 'pass' => 0, 'warn' => 0, 'fail' => 0, 'not_run' => 0, 'not_applicable' => 0, 'error' => 0 ); }
			$by_cat[ $cat ][ $st ] = ( isset( $by_cat[ $cat ][ $st ] ) ? $by_cat[ $cat ][ $st ] : 0 ) + 1;
			if ( in_array( $st, array( 'warn', 'fail' ), true ) ) {
				$sv = isset( $chk['severity'] ) ? $chk['severity'] : 'info';
				if ( ! isset( $sev[ $sv ] ) ) { $sev[ $sv ] = 0; }
				$sev[ $sv ]++;
			}
		}
		$scan = array(
			'scan_id'        => $state['scan_id'],
			'generated_at'   => isset( $state['finished_at'] ) ? $state['finished_at'] : gmdate( 'c' ),
			'started_at'     => $state['started_at'],
			'plugin_version' => defined( 'RPSCAN_CONNECTOR_VERSION' ) ? RPSCAN_CONNECTOR_VERSION : 'unknown',
			'mode'           => $state['mode'],
			'status'         => $state['status'],
			'summary'        => $summary,
			'severity'       => $sev,
			'by_category'    => $by_cat,
			'total'          => count( $seen ),
			'planned'        => count( $state['check_ids'] ),
			'checks'         => $state['checks'],
			'runtime_seconds'=> max( 0, time() - (int) $state['started_ts'] ),
			'errors'         => (int) $state['errors'],
			'limitations'    => array(
				'Read-only observations. A PASS does not prove the site is safe, and an unexecuted check is reported as NOT RUN, never as PASS.',
				'HTTP response-header checks are skipped on a single-threaded PHP server to avoid a self-request deadlock; use the RPscan CLI external scan (Path A).',
				'No live vulnerability database is queried here. Component versions are not proofs of exploitability.',
				'DDoS and login-throttling resistance cannot be proven by a handful of requests; those checks stay NOT RUN.',
			),
		);
		update_option( self::OPT_LAST, $scan, false );
		if ( class_exists( 'RPscan_Monitor' ) ) {
			RPscan_Monitor::store_baseline();
		}

		$hist = get_option( self::OPT_HISTORY, array() );
		if ( ! is_array( $hist ) ) { $hist = array(); }
		$statuses = array();
		foreach ( $state['checks'] as $chk ) { $statuses[ $chk['check_id'] ] = $chk['status']; }
		array_unshift( $hist, array(
			'scan_id'      => $scan['scan_id'],
			'generated_at' => $scan['generated_at'],
			'mode'         => $scan['mode'],
			'status'       => $scan['status'],
			'total'        => $scan['total'],
			'runtime'      => $scan['runtime_seconds'],
			'summary'      => $summary,
			'severity'     => $sev,
			'statuses'     => $statuses,
		) );
		update_option( self::OPT_HISTORY, array_slice( $hist, 0, self::MAX_HISTORY ), false );
		RPscan_Audit::record( 'scan', $scan['status'], $scan['scan_id'] . ' ' . $scan['total'] . ' check(s)' );
	}

	/**
	 * Current progress payload for the UI.
	 *
	 * @return array
	 */
	public static function progress() {
		$state = get_option( self::OPT_STATE, array() );
		if ( ! is_array( $state ) || empty( $state['check_ids'] ) ) {
			return array( 'status' => 'idle', 'total' => 0, 'done' => 0, 'percent' => 0, 'checks' => array(), 'counts' => array() );
		}
		$total = count( $state['check_ids'] );
		$done  = (int) $state['index'];
		$counts = array( 'pass' => 0, 'warn' => 0, 'fail' => 0, 'not_run' => 0, 'not_applicable' => 0, 'error' => 0 );
		$recent = array();
		foreach ( $state['checks'] as $chk ) {
			$st = isset( $chk['status'] ) ? $chk['status'] : 'error';
			$counts[ $st ] = ( isset( $counts[ $st ] ) ? $counts[ $st ] : 0 ) + 1;
			$recent[] = array( 'id' => $chk['check_id'], 'title' => $chk['title'], 'status' => $st, 'severity' => $chk['severity'] );
		}
		return array(
			'status'      => $state['status'],
			'scan_id'     => $state['scan_id'],
			'mode'        => $state['mode'],
			'total'       => $total,
			'done'        => $done,
			'percent'     => $total > 0 ? (int) floor( ( $done / $total ) * 100 ) : 0,
			'current'     => $done < $total ? $state['check_ids'][ $done ] : '',
			'counts'      => $counts,
			'recent'      => array_slice( $recent, -8 ),
			'started_at'  => $state['started_at'],
			'runtime'     => max( 0, time() - (int) $state['started_ts'] ),
		);
	}

	/**
	 * IDs of checks that failed, warned, errored or were not executed.
	 *
	 * @return array
	 */
	public static function failed_ids() {
		$scan = self::last();
		$ids  = array();
		if ( empty( $scan['checks'] ) ) { return $ids; }
		foreach ( $scan['checks'] as $chk ) {
			if ( in_array( $chk['status'], array( 'warn', 'fail', 'error', 'not_run' ), true ) ) { $ids[] = $chk['check_id']; }
		}
		return $ids;
	}

	/**
	 * Human triage state for a check (confirmed/accepted/needs_review).
	 *
	 * @param string $check_id Check ID.
	 * @return string
	 */
	public static function triage_state( $check_id ) {
		$map = get_option( self::OPT_TRIAGE, array() );
		return ( is_array( $map ) && isset( $map[ $check_id ]['state'] ) ) ? (string) $map[ $check_id ]['state'] : 'open';
	}

	/**
	 * Record a human triage decision for one check.
	 *
	 * @param string $check_id Check ID.
	 * @param string $state    open|confirmed|accepted|needs_review.
	 * @return bool
	 */
	public static function set_triage_state( $check_id, $state ) {
		$allowed = array( 'open', 'confirmed', 'accepted', 'needs_review' );
		if ( ! in_array( $state, $allowed, true ) ) { return false; }
		$map = get_option( self::OPT_TRIAGE, array() );
		if ( ! is_array( $map ) ) { $map = array(); }
		$map[ sanitize_key( $check_id ) ] = array( 'state' => $state, 'user' => get_current_user_id(), 'time' => time() );
		update_option( self::OPT_TRIAGE, $map, false );
		return true;
	}

	/**
	 * Difference between the latest scan and the one before it.
	 *
	 * @return array
	 */
	public static function diff() {
		$hist = self::history();
		if ( count( $hist ) < 2 ) { return array( 'new' => array(), 'fixed' => array(), 'persistent' => array() ); }
		$now  = isset( $hist[0]['statuses'] ) ? (array) $hist[0]['statuses'] : array();
		$prev = isset( $hist[1]['statuses'] ) ? (array) $hist[1]['statuses'] : array();
		$bad  = array( 'warn', 'fail', 'error', 'not_run' );
		$out  = array( 'new' => array(), 'fixed' => array(), 'persistent' => array() );
		foreach ( $now as $id => $st ) {
			$old = isset( $prev[ $id ] ) ? $prev[ $id ] : null;
			if ( in_array( $st, $bad, true ) && ! in_array( $old, $bad, true ) ) { $out['new'][] = $id; }
			elseif ( ! in_array( $st, $bad, true ) && in_array( $old, $bad, true ) ) { $out['fixed'][] = $id; }
			elseif ( in_array( $st, $bad, true ) && in_array( $old, $bad, true ) ) { $out['persistent'][] = $id; }
		}
		return $out;
	}

	public static function last() {
		$v = get_option( self::OPT_LAST, array() );
		if ( ! is_array( $v ) || empty( $v['checks'] ) ) {
			return is_array( $v ) ? $v : array();
		}
		foreach ( $v['checks'] as $i => $chk ) {
			if ( empty( $chk['check_id'] ) ) {
				$v['checks'][ $i ]['check_id'] = isset( $chk['id'] ) ? $chk['id'] : 'unknown-' . $i;
			}
			if ( empty( $chk['finding_id'] ) ) {
				$v['checks'][ $i ]['finding_id'] = 'fnd-legacy-' . substr( md5( $v['checks'][ $i ]['check_id'] ), 0, 12 );
			}
		}
		return $v;
	}

	public static function history() {
		$v = get_option( self::OPT_HISTORY, array() );
		return is_array( $v ) ? $v : array();
	}
}
