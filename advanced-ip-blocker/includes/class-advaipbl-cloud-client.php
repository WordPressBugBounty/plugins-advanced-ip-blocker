<?php

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Class ADVAIPBL_Cloud_Client
 *
 * Centralized client for AIB Cloud Portal (v4) authentication, entitlements caching,
 * 1-Click Connect callback handling, and backwards-compatible auth header generation.
 */
class ADVAIPBL_Cloud_Client
{
    public const PORTAL_BASE_URL = 'https://app.advaipbl.com';
    public const ENTITLEMENTS_TRANSIENT = 'advaipbl_cloud_entitlements';
    public const ENTITLEMENTS_STALE_TRANSIENT = 'advaipbl_cloud_entitlements_stale';
    public const ENTITLEMENTS_TTL = 21600; // 6 hours
    public const ENTITLEMENTS_STALE_TTL = 259200; // 72 hours fail-open cache
    public const PORTAL_TOKEN_PREFIX = 'aib_live_';

    /** @var ADVAIPBL_Main */
    private $plugin;

    public function __construct($plugin)
    {
        $this->plugin = $plugin;

        if (is_admin()) {
            add_action('admin_init', [$this, 'handle_connect_callback']);
        }
    }

    /**
     * Returns the currently configured API token (Portal v4 aib_live_* or Legacy v3 AIB_*).
     */
    public function get_token(): string
    {
        return trim((string) ($this->plugin->options['api_token_v3'] ?? ''));
    }

    /**
     * Checks whether a given token (or the active token) is an AIB Cloud Portal v4 token.
     */
    public function is_portal_token(?string $token = null): bool
    {
        $tok = $token !== null ? trim($token) : $this->get_token();
        return $tok !== '' && strpos($tok, self::PORTAL_TOKEN_PREFIX) === 0;
    }

    /**
     * Normalizes the site host identically to the AIB Cloud Portal.
     */
    public function get_site_domain(): string
    {
        $host = (string) wp_parse_url(home_url(), PHP_URL_HOST);
        $host = strtolower(trim($host));
        $host = (string) preg_replace('/^www\./', '', $host);

        return rtrim($host, '.');
    }

    /**
     * Computes the deterministic SHA-256 site hash expected by X-AIB-Site-Hash.
     */
    public function get_site_hash(): string
    {
        $domain = $this->get_site_domain();
        return $domain !== '' ? hash('sha256', $domain) : '';
    }

    /**
     * Builds unified authentication and telemetry headers for all AIB Cloud API calls.
     */
    public function get_auth_headers(?string $token = null, array $extra_headers = []): array
    {
        $tok = $token !== null ? trim($token) : $this->get_token();
        $headers = [
            'Accept' => 'application/json',
        ];

        if ($tok !== '') {
            $headers['Authorization'] = 'Bearer ' . $tok;
            $headers['X-AIB-Auth'] = 'Bearer ' . $tok;
        }

        $site_hash = $this->get_site_hash();
        if ($site_hash !== '') {
            $headers['X-AIB-Site-Hash'] = $site_hash;
        }

        if (defined('ADVAIPBL_VERSION')) {
            $headers['X-AIB-Version'] = ADVAIPBL_VERSION;
        }

        global $wp_version;
        if (!empty($wp_version)) {
            $headers['X-AIB-WP-Version'] = (string) $wp_version;
        }

        $headers['X-AIB-PHP-Version'] = PHP_VERSION;

        return array_merge($headers, $extra_headers);
    }

    /**
     * Returns the current entitlements payload (cached 6h with 72h fail-open fallback).
     */
    public function get_entitlements(bool $force_refresh = false): array
    {
        $token = $this->get_token();
        if ($token === '') {
            return [
                'status'           => 'disconnected',
                'tier'             => 'none',
                'auth_source'      => 'none',
                'account_verified' => false,
                'features'         => [],
            ];
        }

        if (!$this->is_portal_token($token)) {
            return [
                'status'           => 'active',
                'tier'             => 'legacy_v3',
                'auth_source'      => 'legacy_v3',
                'account_verified' => false,
                'features'         => [
                    'community_blocklist'     => true,
                    'community_report'        => true,
                    'waf_zeroday'             => 'standard',
                    'waf_advanced_cloud'      => 'standard',
                    'fim_cloud_signatures'    => 'standard',
                ],
            ];
        }

        if (!$force_refresh) {
            $cached = get_transient(self::ENTITLEMENTS_TRANSIENT);
            if (is_array($cached) && ($cached['token_sig'] ?? '') === $this->token_fingerprint($token)) {
                return $cached;
            }
        }

        $url = apply_filters('advaipbl_portal_entitlements_url', self::PORTAL_BASE_URL . '/api/v4/entitlements');
        $response = wp_safe_remote_get($url, [
            'headers'     => $this->get_auth_headers($token),
            'timeout'     => 8,
            'redirection' => 0,
            'sslverify'   => true,
        ]);

        if (is_wp_error($response)) {
            $stale = get_transient(self::ENTITLEMENTS_STALE_TRANSIENT);
            if (is_array($stale) && ($stale['token_sig'] ?? '') === $this->token_fingerprint($token)) {
                $stale['from_stale_cache'] = true;
                return $stale;
            }

            return [
                'status'           => 'unreachable',
                'tier'             => 'unknown',
                'auth_source'      => 'portal_v4',
                'account_verified' => false,
                'features'         => [],
                'error'            => $response->get_error_message(),
            ];
        }

        $code = wp_remote_retrieve_response_code($response);
        $body = json_decode(wp_remote_retrieve_body($response), true);

        if ($code === 200 && is_array($body) && ($body['status'] ?? '') === 'active') {
            $entitlements = [
                'status'           => 'active',
                'tier'             => sanitize_key((string) ($body['tier'] ?? 'cloud_free')),
                'auth_source'      => 'portal_v4',
                'account_verified' => !empty($body['account_verified']),
                'site'             => is_array($body['site'] ?? null) ? $body['site'] : [],
                'features'         => is_array($body['features'] ?? null) ? $body['features'] : [],
                'server_time'      => (int) ($body['server_time'] ?? time()),
                'checked_at'       => time(),
                'token_sig'        => $this->token_fingerprint($token),
            ];

            set_transient(self::ENTITLEMENTS_TRANSIENT, $entitlements, self::ENTITLEMENTS_TTL);
            set_transient(self::ENTITLEMENTS_STALE_TRANSIENT, $entitlements, self::ENTITLEMENTS_STALE_TTL);

            if (isset($this->plugin->cron_manager) && method_exists($this->plugin->cron_manager, 'schedule_jobs')) {
                $this->plugin->cron_manager->schedule_jobs();
            }

            return $entitlements;
        }

        $this->clear_entitlements_cache();

        return [
            'status'           => ($code === 401 || $code === 403) ? 'unauthorized' : 'error',
            'tier'             => 'none',
            'auth_source'      => 'portal_v4',
            'account_verified' => false,
            'features'         => [],
            'error'            => is_array($body) ? sanitize_text_field((string) ($body['error'] ?? $body['message'] ?? 'Invalid token')) : 'HTTP ' . $code,
        ];
    }

    /**
     * Clears cached entitlements when the API token changes or is disconnected.
     */
    public function clear_entitlements_cache(): void
    {
        delete_transient(self::ENTITLEMENTS_TRANSIENT);
        delete_transient(self::ENTITLEMENTS_STALE_TRANSIENT);
    }

    /**
     * Generates a signed 1-Click Connect URL targeting app.advaipbl.com/connect.
     */
    public function get_connect_url(): string
    {
        $user_id = get_current_user_id();
        $state_key = 'advaipbl_cloud_connect_state_' . $user_id;
        $state = get_transient($state_key);

        if (!is_string($state) || strlen($state) < 24) {
            try {
                $state = bin2hex(random_bytes(16));
            } catch (\Throwable $e) {
                $state = wp_generate_password(32, false, false);
            }
            set_transient($state_key, $state, 15 * MINUTE_IN_SECONDS);
        }

        $return_url = admin_url('admin.php?page=advaipbl_settings_page&tab=settings&sub-tab=general_settings&advaipbl_cloud_callback=1');
        $portal_connect = apply_filters('advaipbl_portal_connect_url', self::PORTAL_BASE_URL . '/connect');

        return add_query_arg([
            'site'       => rawurlencode($this->get_site_domain()),
            'return_url' => rawurlencode($return_url),
            'state'      => rawurlencode($state),
        ], $portal_connect);
    }

    /**
     * Processes the 1-Click Connect redirect callback from app.advaipbl.com
     * using OAuth2-style single-use authorization code exchange over HTTPS POST.
     */
    public function handle_connect_callback(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Validated via per-user cryptographic state transient below.
        if (empty($_GET['aib_cloud_code']) || empty($_GET['aib_cloud_state'])) {
            return;
        }

        if (!current_user_can('advaipbl_manage_settings')) {
            return;
        }

        $user_id = get_current_user_id();
        $state_key = 'advaipbl_cloud_connect_state_' . $user_id;
        $expected_state = (string) get_transient($state_key);

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $received_state = sanitize_text_field(wp_unslash($_GET['aib_cloud_state']));
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        $received_code = sanitize_text_field(wp_unslash($_GET['aib_cloud_code']));

        delete_transient($state_key);

        $redirect_base = admin_url('admin.php?page=advaipbl_settings_page&tab=settings&sub-tab=general_settings');

        if ($expected_state === '' || $received_state === '' || !hash_equals($expected_state, $received_state)) {
            wp_safe_redirect(add_query_arg('aib-cloud-error', 'invalid_state', $redirect_base) . '#section-community_network');
            exit;
        }

        if (strpos($received_code, 'aib_code_') !== 0 || strlen($received_code) < 30) {
            wp_safe_redirect(add_query_arg('aib-cloud-error', 'invalid_code', $redirect_base) . '#section-community_network');
            exit;
        }

        $exchange_url = apply_filters('advaipbl_portal_exchange_url', self::PORTAL_BASE_URL . '/api/v4/connect/exchange');
        $exchange_response = wp_safe_remote_post($exchange_url, [
            'headers'     => [
                'Content-Type' => 'application/json',
                'Accept'       => 'application/json',
            ],
            'body'        => wp_json_encode([
                'code'      => $received_code,
                'site_hash' => $this->get_site_hash(),
            ]),
            'timeout'     => 10,
            'redirection' => 0,
            'sslverify'   => true,
        ]);

        if (is_wp_error($exchange_response) || wp_remote_retrieve_response_code($exchange_response) !== 200) {
            $err_detail = is_wp_error($exchange_response) ? $exchange_response->get_error_message() : 'HTTP ' . wp_remote_retrieve_response_code($exchange_response);
            $this->plugin->log_event('AIB Cloud Portal code exchange failed: ' . $err_detail, 'error');
            wp_safe_redirect(add_query_arg('aib-cloud-error', 'exchange_failed', $redirect_base) . '#section-community_network');
            exit;
        }

        $exchange_body = json_decode(wp_remote_retrieve_body($exchange_response), true);
        $received_token = is_array($exchange_body) ? sanitize_text_field((string) ($exchange_body['token'] ?? '')) : '';

        if (!$this->is_portal_token($received_token) || strlen($received_token) < 40) {
            wp_safe_redirect(add_query_arg('aib-cloud-error', 'invalid_token', $redirect_base) . '#section-community_network');
            exit;
        }

        $options = get_option(ADVAIPBL_Main::OPTION_SETTINGS, []);
        if (!is_array($options)) {
            $options = [];
        }

        $options['api_token_v3'] = $received_token;
        update_option(ADVAIPBL_Main::OPTION_SETTINGS, $options);
        $this->plugin->options = $options;

        $this->clear_entitlements_cache();
        $entitlements = $this->get_entitlements(true);

        if (($entitlements['status'] ?? '') === 'active') {
            $tier = strtoupper(str_replace('_', ' ', (string) ($entitlements['tier'] ?? 'cloud_free')));
            $this->plugin->log_event('Connected to AIB Cloud Portal successfully (Plan: ' . $tier . ').', 'info');
            wp_safe_redirect(add_query_arg('aib-cloud-connected', '1', $redirect_base) . '#section-community_network');
            exit;
        }

        $this->plugin->log_event('AIB Cloud Portal connection saved, but token verification returned: ' . ($entitlements['error'] ?? 'unknown'), 'warning');
        wp_safe_redirect(add_query_arg('aib-cloud-error', 'verification_failed', $redirect_base) . '#section-community_network');
        exit;
    }

    /**
     * Returns a short non-reversible fingerprint of the token for cache binding.
     */
    private function token_fingerprint(string $token): string
    {
        return substr(hash('sha256', $token), 0, 16);
    }
}
