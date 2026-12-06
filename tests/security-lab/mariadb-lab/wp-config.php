<?php
define('DB_NAME','wordpress');
define('DB_USER','wordpress');
define('DB_PASSWORD','labpass');
define('DB_HOST','127.0.0.1');
define('DB_CHARSET','utf8mb4');
define('DB_COLLATE','');
define('AUTH_KEY','lab-only-mariadb-auth-key-not-a-secret-0001');
define('SECURE_AUTH_KEY','lab-only-mariadb-secure-auth-key-not-a-secret-0002');
define('LOGGED_IN_KEY','lab-only-mariadb-logged-in-key-not-a-secret-0003');
define('NONCE_KEY','lab-only-mariadb-nonce-key-not-a-secret-0004');
define('AUTH_SALT','lab-only-mariadb-auth-salt-not-a-secret-0005');
define('SECURE_AUTH_SALT','lab-only-mariadb-secure-salt-not-a-secret-0006');
define('LOGGED_IN_SALT','lab-only-mariadb-logged-in-salt-not-a-secret-0007');
define('NONCE_SALT','lab-only-mariadb-nonce-salt-not-a-secret-0008');
$table_prefix = 'wp_';
define('WP_DEBUG', false);
define('WP_HOME','http://127.0.0.1:18091');
define('WP_SITEURL','http://127.0.0.1:18091');
if ( ! defined('ABSPATH') ) { define('ABSPATH', __DIR__ . '/'); }
require_once ABSPATH . 'wp-settings.php';
