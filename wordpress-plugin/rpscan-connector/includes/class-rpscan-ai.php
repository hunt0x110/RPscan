<?php
/**
 * Optional AI provider settings (server side).
 *
 * Stores only what is needed to call a provider: protocol, base URL, model and
 * an encrypted API key. The key is encrypted with AES-256-GCM using a key
 * derived from the site's AUTH_KEY, is never returned to the browser, and is
 * never written to a report or the audit log. Every request is capability- and
 * nonce-gated by the admin controller; this class only holds the mechanics.
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

/**
 * Provider catalogue, encrypted key storage and a bounded connectivity test.
 */
class RPscan_AI {

	const OPTION = 'rpscan_connector_ai_provider';
	const CIPHER = 'aes-256-gcm';

	/**
	 * Supported providers and the protocol each one speaks. Model IDs are not
	 * baked in: the administrator enters the model that the provider documents.
	 *
	 * @return array
	 */
	public static function providers() {
		return array(
			'openai'     => array( 'label' => 'OpenAI', 'protocol' => 'openai', 'base' => 'https://api.openai.com/v1' ),
			'anthropic'  => array( 'label' => 'Anthropic Claude', 'protocol' => 'anthropic', 'base' => 'https://api.anthropic.com/v1' ),
			'gemini'     => array( 'label' => 'Google Gemini', 'protocol' => 'gemini', 'base' => 'https://generativelanguage.googleapis.com/v1beta' ),
			'deepseek'   => array( 'label' => 'DeepSeek', 'protocol' => 'openai', 'base' => 'https://api.deepseek.com/v1' ),
			'openrouter' => array( 'label' => 'OpenRouter', 'protocol' => 'openai', 'base' => 'https://openrouter.ai/api/v1' ),
			'groq'       => array( 'label' => 'Groq', 'protocol' => 'openai', 'base' => 'https://api.groq.com/openai/v1' ),
			'mistral'    => array( 'label' => 'Mistral AI', 'protocol' => 'openai', 'base' => 'https://api.mistral.ai/v1' ),
			'xai'        => array( 'label' => 'xAI', 'protocol' => 'openai', 'base' => 'https://api.x.ai/v1' ),
			'azure'      => array( 'label' => 'Azure OpenAI', 'protocol' => 'openai', 'base' => '' ),
			'bedrock'    => array( 'label' => 'Amazon Bedrock (adapter not implemented)', 'protocol' => 'none', 'base' => '' ),
			'ollama'     => array( 'label' => 'Ollama (local)', 'protocol' => 'ollama', 'base' => 'http://127.0.0.1:11434' ),
			'lmstudio'   => array( 'label' => 'LM Studio (local)', 'protocol' => 'openai', 'base' => 'http://127.0.0.1:1234/v1' ),
			'vllm'       => array( 'label' => 'vLLM / local OpenAI-compatible', 'protocol' => 'openai', 'base' => 'http://127.0.0.1:8000/v1' ),
			'custom'     => array( 'label' => 'Custom OpenAI-compatible', 'protocol' => 'openai', 'base' => '' ),
		);
	}

	/**
	 * Stored settings without the key.
	 *
	 * @return array
	 */
	public static function settings() {
		$raw = get_option( self::OPTION, array() );
		return is_array( $raw ) ? $raw : array();
	}

	/**
	 * Whether an encrypted key exists.
	 *
	 * @return bool
	 */
	public static function has_key() {
		$s = self::settings();
		return ! empty( $s['key'] );
	}

	/**
	 * Encryption key derived from AUTH_KEY. A site without AUTH_KEY cannot store
	 * a provider key, which is safer than storing plaintext.
	 *
	 * @return string|null
	 */
	private static function cipher_key() {
		if ( ! defined( 'AUTH_KEY' ) || '' === (string) AUTH_KEY || ! function_exists( 'openssl_encrypt' ) ) {
			return null;
		}
		return hash( 'sha256', 'rpscan-connector-ai|' . AUTH_KEY, true );
	}

	/**
	 * Encrypt and store a key. Returns false when crypto is unavailable.
	 *
	 * @param string $plain Plain key.
	 * @return bool
	 */
	public static function store_key( $plain ) {
		$key = self::cipher_key();
		if ( null === $key || '' === $plain ) {
			return false;
		}
		$iv  = random_bytes( 12 );
		$tag = '';
		$ct  = openssl_encrypt( $plain, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag );
		if ( false === $ct ) {
			return false;
		}
		$s        = self::settings();
		$s['key'] = bin2hex( $iv . $tag . $ct );
		update_option( self::OPTION, $s, false );
		return true;
	}

	/**
	 * Decrypt the stored key. Never returned to a page.
	 *
	 * @return string
	 */
	private static function read_key() {
		$s = self::settings();
		if ( empty( $s['key'] ) ) {
			return '';
		}
		$key = self::cipher_key();
		$hex = (string) $s['key'];
		$raw = ctype_xdigit( $hex ) && 0 === strlen( $hex ) % 2 ? hex2bin( $hex ) : false;
		if ( null === $key || false === $raw || strlen( $raw ) < 29 ) {
			return '';
		}
		$iv  = substr( $raw, 0, 12 );
		$tag = substr( $raw, 12, 16 );
		$ct  = substr( $raw, 28 );
		$out = openssl_decrypt( $ct, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag );
		return false === $out ? '' : $out;
	}

	/**
	 * Remove the stored key but keep provider settings.
	 *
	 * @return void
	 */
	public static function delete_key() {
		$s = self::settings();
		unset( $s['key'] );
		update_option( self::OPTION, $s, false );
	}

	/**
	 * Delete the whole provider connection.
	 *
	 * @return void
	 */
	public static function delete_provider() {
		delete_option( self::OPTION );
	}

	/**
	 * Save non-secret provider settings.
	 *
	 * @param array $in Input.
	 * @return bool
	 */
	public static function save( $in ) {
		$providers = self::providers();
		$id        = isset( $in['provider'] ) ? sanitize_key( $in['provider'] ) : 'custom';
		if ( ! isset( $providers[ $id ] ) ) {
			return false;
		}
		$base  = isset( $in['base_url'] ) ? esc_url_raw( trim( (string) $in['base_url'] ) ) : '';
		$model = isset( $in['model'] ) ? sanitize_text_field( (string) $in['model'] ) : '';
		$s     = self::settings();
		$s     = array_merge(
			is_array( $s ) ? $s : array(),
			array(
				'provider' => $id,
				'protocol' => $providers[ $id ]['protocol'],
				'base_url' => $base,
				'model'    => $model,
				'timeout'  => max( 5, min( 120, isset( $in['timeout'] ) ? (int) $in['timeout'] : 30 ) ),
				'requests' => max( 1, min( 25, isset( $in['requests'] ) ? (int) $in['requests'] : 4 ) ),
				'updated'  => gmdate( 'c' ),
			)
		);
		update_option( self::OPTION, $s, false );
		return true;
	}

	/**
	 * Reject targets that are not a documented provider endpoint. Loopback is
	 * allowed only when the lab opt-in is enabled, which keeps the test useful
	 * for Ollama without turning the connector into an SSRF primitive.
	 *
	 * @param string $url URL to check.
	 * @return true|WP_Error
	 */
	private static function check_target( $url ) {
		$parts = wp_parse_url( $url );
		if ( empty( $parts['host'] ) || empty( $parts['scheme'] ) ) {
			return new WP_Error( 'rpscan_ai_url', 'Provider URL is not a valid absolute URL.' );
		}
		$host   = strtolower( $parts['host'] );
		$scheme = strtolower( $parts['scheme'] );
		$loop   = ( '127.0.0.1' === $host || 'localhost' === $host || '::1' === $host );
		if ( 'https' !== $scheme && ! ( $loop && (bool) get_option( 'rpscan_connector_allow_insecure_local', false ) ) ) {
			return new WP_Error( 'rpscan_ai_url', 'HTTPS is required for AI providers (loopback needs the lab opt-in).' );
		}
		if ( ! $loop ) {
			$ip = gethostbyname( $host );
			if ( $ip && filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) === false ) {
				return new WP_Error( 'rpscan_ai_url', 'Provider resolves to a private address.' );
			}
		}
		return true;
	}

	/**
	 * Build the provider request for a one-line test prompt.
	 *
	 * @param string $protocol Protocol.
	 * @param string $base     Base URL.
	 * @param string $model    Model id.
	 * @param string $key      API key.
	 * @return array|WP_Error {url, headers, body}
	 */
	private static function request_parts( $protocol, $base, $model, $key ) {
		$base  = rtrim( $base, '/' );
		$prompt = 'Reply with exactly: pong';
		if ( 'openai' === $protocol ) {
			return array(
				'url'     => $base . '/chat/completions',
				'headers' => array( 'Authorization' => 'Bearer ' . $key, 'Content-Type' => 'application/json' ),
				'body'    => wp_json_encode( array( 'model' => $model, 'max_tokens' => 16, 'messages' => array( array( 'role' => 'user', 'content' => $prompt ) ) ) ),
			);
		}
		if ( 'anthropic' === $protocol ) {
			return array(
				'url'     => $base . '/messages',
				'headers' => array( 'x-api-key' => $key, 'anthropic-version' => '2023-06-01', 'Content-Type' => 'application/json' ),
				'body'    => wp_json_encode( array( 'model' => $model, 'max_tokens' => 16, 'messages' => array( array( 'role' => 'user', 'content' => $prompt ) ) ) ),
			);
		}
		if ( 'gemini' === $protocol ) {
			return array(
				'url'     => $base . '/models/' . rawurlencode( $model ) . ':generateContent',
				'headers' => array( 'x-goog-api-key' => $key, 'Content-Type' => 'application/json' ),
				'body'    => wp_json_encode( array( 'contents' => array( array( 'parts' => array( array( 'text' => $prompt ) ) ) ) ) ),
			);
		}
		if ( 'ollama' === $protocol ) {
			return array(
				'url'     => $base . '/api/chat',
				'headers' => array( 'Content-Type' => 'application/json' ),
				'body'    => wp_json_encode( array( 'model' => $model, 'stream' => false, 'messages' => array( array( 'role' => 'user', 'content' => $prompt ) ) ) ),
			);
		}
		return new WP_Error( 'rpscan_ai_protocol', 'This provider needs an adapter that is not implemented yet.' );
	}

	/**
	 * Send one bounded request and verify that a model answer came back.
	 *
	 * @return array {ok: bool, message: string, latency_ms: int}
	 */
	public static function test_connection() {
		$s = self::settings();
		$protocol = isset( $s['protocol'] ) ? (string) $s['protocol'] : 'openai';
		$base     = isset( $s['base_url'] ) ? (string) $s['base_url'] : '';
		$model    = isset( $s['model'] ) ? (string) $s['model'] : '';
		$key      = self::read_key();
		if ( 'none' === $protocol ) {
			return array( 'ok' => false, 'message' => 'This provider has no adapter yet.', 'latency_ms' => 0 );
		}
		if ( '' === $base || '' === $model ) {
			return array( 'ok' => false, 'message' => 'Base URL and model are required.', 'latency_ms' => 0 );
		}
		$target = self::check_target( $base );
		if ( is_wp_error( $target ) ) {
			return array( 'ok' => false, 'message' => $target->get_error_message(), 'latency_ms' => 0 );
		}
		$parts = self::request_parts( $protocol, $base, $model, $key );
		if ( is_wp_error( $parts ) ) {
			return array( 'ok' => false, 'message' => $parts->get_error_message(), 'latency_ms' => 0 );
		}
		$start = microtime( true );
		$res   = wp_remote_post(
			$parts['url'],
			array(
				'timeout'     => isset( $s['timeout'] ) ? (int) $s['timeout'] : 30,
				'redirection' => 0,
				'headers'     => $parts['headers'],
				'body'        => $parts['body'],
			)
		);
		$ms = (int) round( ( microtime( true ) - $start ) * 1000 );
		if ( is_wp_error( $res ) ) {
			return array( 'ok' => false, 'message' => 'Request failed: ' . sanitize_text_field( $res->get_error_message() ), 'latency_ms' => $ms );
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		$body = (string) wp_remote_retrieve_body( $res );
		if ( 200 !== $code ) {
			return array( 'ok' => false, 'message' => 'Provider returned HTTP ' . $code . ' (no secret is shown).', 'latency_ms' => $ms );
		}
		$data = json_decode( $body, true );
		$text = '';
		if ( is_array( $data ) ) {
			$text = (string) ( $data['choices'][0]['message']['content'] ?? $data['content'][0]['text'] ?? $data['candidates'][0]['content']['parts'][0]['text'] ?? $data['message']['content'] ?? '' );
		}
		if ( '' === trim( $text ) ) {
			return array( 'ok' => false, 'message' => 'The endpoint answered but returned no model text; it is not treated as a working model.', 'latency_ms' => $ms );
		}
		return array( 'ok' => true, 'message' => 'Model answered in ' . $ms . ' ms: ' . sanitize_text_field( substr( trim( $text ), 0, 60 ) ), 'latency_ms' => $ms );
	}
}
