<?php

if (! defined('ABSPATH')) {
    exit;
}

class ADVAIPBL_Site_Scanner
{
    private $plugin;

    public function __construct(ADVAIPBL_Main $plugin_instance)
    {
        $this->plugin = $plugin_instance;
    }

    /**
     * Performs a complete scan of the local environment.
     * @return array Scan results.
     */
    public function run_local_scan()
    {
        $results = [];

        if (($this->plugin->options['scan_check_php'] ?? '1') !== '0') {
            $results['php'] = $this->check_php_version();
        } else {
            $results['php'] = [ 'status' => 'skipped', 'message' => __('Skipped by settings.', 'advanced-ip-blocker'), 'current' => phpversion() ];
        }

        if (($this->plugin->options['scan_check_wp'] ?? '1') !== '0') {
            $results['wordpress'] = $this->check_wp_version();
        } else {
            $results['wordpress'] = [ 'status' => 'skipped', 'message' => __('Skipped by settings.', 'advanced-ip-blocker'), 'current' => get_bloginfo('version') ];
        }

        $results['database'] = $this->check_db_version();

        if (($this->plugin->options['scan_check_debug'] ?? '1') !== '0') {
            $results['debug_mode'] = $this->check_debug_mode();
        } else {
            $results['debug_mode'] = [ 'status' => 'skipped', 'message' => __('Skipped by settings.', 'advanced-ip-blocker') ];
        }

        if (($this->plugin->options['scan_check_updates'] ?? '1') !== '0') {
            $results['updates'] = $this->check_pending_updates();
        } else {
            $results['updates'] = [
                'plugins' => 0,
                'themes' => 0,
                'status' => 'skipped',
                'plugin_details' => [],
                'theme_details' => [],
                'details' => []
            ];
        }

        if (($this->plugin->options['scan_check_ssl'] ?? '1') !== '0') {
            $results['ssl'] = $this->check_ssl();
        } else {
            $results['ssl'] = [ 'status' => 'skipped', 'message' => __('Skipped by settings.', 'advanced-ip-blocker') ];
        }

        $results['themes_list'] = $this->get_themes_status_list();
        $results['proxy_health'] = $this->check_proxy_and_whitelist_health();
        $results['plugin_conflicts'] = $this->check_security_plugin_conflicts();
        $results['modules_health'] = $this->check_internal_modules_health();

        return apply_filters('advaipbl_site_scanner_results', $results);
    }

    /**
     * Get detailed status list of all installed themes.
     * @return array
     */
    private function get_themes_status_list()
    {
        $all_themes = wp_get_themes();
        $update_data = get_site_transient('update_themes');
        $active_theme = wp_get_theme();
        $parent_theme = $active_theme->parent();

        $themes_list = [];

        foreach ($all_themes as $slug => $theme) {
            $is_active = ($active_theme->get_stylesheet() === $slug);
            $is_parent = ($parent_theme && $parent_theme->get_stylesheet() === $slug);
            $is_child = (bool) $theme->parent();
            $parent_name = $is_child ? $theme->parent()->get('Name') : '';
            $parent_version = $is_child ? $theme->parent()->get('Version') : '';

            $has_update = false;
            $update_version = '';
            if (isset($update_data->response[$slug])) {
                $has_update = true;
                $update_info = $update_data->response[$slug];
                if (is_array($update_info)) {
                    $update_version = $update_info['new_version'] ?? '';
                } elseif (is_object($update_info)) {
                    $update_version = $update_info->new_version ?? '';
                }
            }

            $themes_list[$slug] = [
                'name' => $theme->get('Name'),
                'version' => $theme->get('Version'),
                'is_active' => $is_active,
                'is_parent' => $is_parent,
                'is_child' => $is_child,
                'parent_name' => $parent_name,
                'parent_version' => $parent_version,
                'has_update' => $has_update,
                'new_version' => $update_version,
                'author' => $theme->get('Author'),
                'screenshot' => $theme->get_screenshot(),
            ];
        }

        return $themes_list;
    }

    private function check_php_version()
    {
        $version = phpversion();

        $status = 'critical';
        $message = __('End of Life (EOL). Obsolete and without official security support. Update immediately.', 'advanced-ip-blocker');

        if (version_compare($version, '8.4', '>=')) {
            $status = 'good';
            $message = __('Actively supported and secure.', 'advanced-ip-blocker');
        } elseif (version_compare($version, '8.3', '>=')) {
            $status = 'good';
            $message = __('Supported and secure (Security patches until Dec 2027).', 'advanced-ip-blocker');
        } elseif (version_compare($version, '8.2', '>=')) {
            $status = 'warning';
            $message = __('Security updates only (until Dec 2026). Plan upgrading to PHP 8.3+ soon.', 'advanced-ip-blocker');
        }

        return ['current' => $version, 'status' => $status, 'message' => $message];
    }

    private function check_wp_version()
    {
        global $wp_version;
        $core_updates = get_site_transient('update_core');

        $status = 'good';
        $message = __('You are running the latest version.', 'advanced-ip-blocker');

        if (isset($core_updates->updates) && !empty($core_updates->updates)) {
            foreach ($core_updates->updates as $update) {
                if ($update->response === 'upgrade') {
                    $status = 'critical';

                    /* translators: %s is a placeholder */
                    $message = sprintf(__('Outdated. New version %s is available.', 'advanced-ip-blocker'), $update->current);
                    break;
                }
            }
        }

        return ['current' => $wp_version, 'status' => $status, 'message' => $message];
    }

    private function check_db_version()
    {
        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $version = $wpdb->get_var("SELECT VERSION()");

        return ['current' => $version, 'status' => 'info', 'message' => __('Database engine version.', 'advanced-ip-blocker')];
    }

    private function check_debug_mode()
    {
        if (defined('WP_DEBUG') && WP_DEBUG) {
            if (defined('WP_DEBUG_LOG') && WP_DEBUG_LOG && defined('WP_DEBUG_DISPLAY') && !WP_DEBUG_DISPLAY) {
                return ['status' => 'warning', 'message' => __('Enabled (Log Only). Good for dev, risky for prod.', 'advanced-ip-blocker')];
            }

            return ['status' => 'critical', 'message' => __('Enabled and displaying errors. Security risk!', 'advanced-ip-blocker')];
        }

        return ['status' => 'good', 'message' => __('Disabled. (Secure)', 'advanced-ip-blocker')];
    }

    private function check_pending_updates()
    {
        $plugin_updates = get_site_transient('update_plugins');
        $theme_updates = get_site_transient('update_themes');

        $p_count = isset($plugin_updates->response) ? count($plugin_updates->response) : 0;
        $t_count = isset($theme_updates->response) ? count($theme_updates->response) : 0;

        $status = ($p_count + $t_count === 0) ? 'good' : 'warning';
        if ($p_count + $t_count > 5) {
            $status = 'critical';
        }

        $details = [];
        if (isset($plugin_updates->response) && is_array($plugin_updates->response)) {
            $details = array_merge($details, $plugin_updates->response);
        }
        if (isset($theme_updates->response) && is_array($theme_updates->response)) {
            $details = array_merge($details, $theme_updates->response);
        }

        return [
            'plugins' => $p_count,
            'themes' => $t_count,
            'status' => $status,
            'plugin_details' => $plugin_updates->response ?? [],
            'theme_details'  => $theme_updates->response ?? [],
            'details'        => $details
        ];
    }

    private function check_ssl()
    {
        $raw_site_url = (string) get_option('siteurl', '');
        $raw_home_url = (string) get_option('home', '');
        $is_configured_ssl = (stripos($raw_site_url, 'https://') === 0 || stripos($raw_home_url, 'https://') === 0);

        return (is_ssl() || $is_configured_ssl)
            ? ['status' => 'good', 'message' => __('Active.', 'advanced-ip-blocker')]
            : ['status' => 'critical', 'message' => __('Inactive. Your site is not using HTTPS.', 'advanced-ip-blocker')];
    }

    /**
     * Scans installed plugins against the remote AIB API.
     * @return array
     */
    public function check_vulnerabilities_via_api()
    {
        if (isset($this->plugin->options['scan_check_vulnerabilities']) && $this->plugin->options['scan_check_vulnerabilities'] === '0') {
            return ['status' => 'skipped', 'count' => 0, 'details' => [], 'message' => __('Skipped by settings.', 'advanced-ip-blocker')];
        }

        if (! function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $payload = [];

        $all_plugins = get_plugins();
        foreach ($all_plugins as $path => $data) {
            $slug = dirname($path);
            if ($slug === '.') {
                $slug = basename($path, '.php');
            }
            $payload[$slug] = $data['Version'];
        }

        $all_themes = wp_get_themes();
        foreach ($all_themes as $slug => $theme) {
            if ($theme->parent()) {
                $parent_slug = $theme->get_template();
                $parent_version = $theme->parent()->get('Version');
                if (!empty($parent_slug) && !empty($parent_version)) {
                    $payload[$parent_slug] = $parent_version;
                }
                continue;
            }
            $payload[$slug] = $theme->get('Version');
        }

        $api_url = 'https://advaipbl.com/wp-json/aib-scanner/v2/check?v=' . ADVAIPBL_VERSION;
        $site_hash = hash('sha256', (string) (get_option('home') ?: get_option('siteurl') ?: get_site_url()));

        $headers = [
            'Content-Type' => 'application/json',
            'X-AIB-Site-Hash' => $site_hash
        ];

        if (!empty($this->plugin->options['api_token_v3'])) {
            $api_url = 'https://advaipbl.com/wp-json/aib-api/v3/scanner/check?v=' . ADVAIPBL_VERSION;
            $headers = $this->plugin->get_api_auth_headers($this->plugin->options['api_token_v3'], [
                'Content-Type' => 'application/json',
            ]);
        }

        $response = wp_remote_post($api_url, [
            'body'    => wp_json_encode($payload),
            'headers' => $headers,
            'timeout' => 15
        ]);

        if (is_wp_error($response)) {
            return ['status' => 'error', 'message' => 'API Error'];
        }

        $body = wp_remote_retrieve_body($response);
        $vulnerabilities = json_decode($body, true);

        if (empty($vulnerabilities) || !is_array($vulnerabilities)) {
            return ['status' => 'clean', 'count' => 0, 'details' => []];
        }

        // Failsafe filter: Validate reported vulnerabilities against locally installed versions
        // to eliminate false positives (e.g. "Flatsome <= 3.20.5" when 3.20.11 is installed).
        foreach ($vulnerabilities as $slug => $vuln_item) {
            $installed_ver = $payload[$slug] ?? null;
            if (empty($installed_ver)) {
                continue;
            }

            $vuln_data = is_array($vuln_item) ? (isset($vuln_item[0]) ? $vuln_item[0] : $vuln_item) : null;
            if (!$vuln_data) {
                continue;
            }

            // 1. Check if patched version is specified and installed version is already >= patched
            $patched_in = $vuln_data['software'][0]['patched_versions'][0] ?? null;
            if (empty($patched_in) && !empty($vuln_data['fix']) && preg_match('/Update to\s+([0-9]+(?:\.[0-9]+)+)/i', $vuln_data['fix'], $m_fix)) {
                $patched_in = $m_fix[1];
            }
            if (!empty($patched_in) && $patched_in !== 'Unknown' && version_compare($installed_ver, $patched_in, '>=')) {
                unset($vulnerabilities[$slug]);
                continue;
            }

            // 2. Check if vulnerability title specifies affected upper bound (e.g. "<= 3.20.5" or "< 3.20.5")
            if (!empty($vuln_data['title'])) {
                if (preg_match('/<=\s*([0-9]+(?:\.[0-9]+)+)/', $vuln_data['title'], $m_lte)) {
                    if (version_compare($installed_ver, $m_lte[1], '>')) {
                        unset($vulnerabilities[$slug]);
                        continue;
                    }
                } elseif (preg_match('/<\s*([0-9]+(?:\.[0-9]+)+)/', $vuln_data['title'], $m_lt)) {
                    if (version_compare($installed_ver, $m_lt[1], '>=')) {
                        unset($vulnerabilities[$slug]);
                        continue;
                    }
                }
            }
        }

        if (empty($vulnerabilities)) {
            return ['status' => 'clean', 'count' => 0, 'details' => []];
        }

        return [
            'status' => 'vulnerable',
            'count' => count($vulnerabilities),
            'details' => $vulnerabilities
        ];
    }

    /**
     * Checks the server IP reputation against configured blocklists.
     * @return array Check results.
     */
    public function check_server_reputation()
    {
        $server_ip = $this->plugin->get_server_ip();

        if (! $server_ip) {
            return [
                'status' => 'error',
                'message' => __('Could not determine server IP address.', 'advanced-ip-blocker')
            ];
        }

        $results = [
            'ip' => $server_ip,
            'status' => 'clean',
            'checks' => []
        ];

        $aib_status = 'clean';
        $aib_detail = '';

        $api_check_url = 'https://advaipbl.com/wp-json/aib-scanner/v2/check-ip?ip=' . $server_ip . '&v=' . ADVAIPBL_VERSION;
        $site_hash = hash('sha256', (string) (get_option('home') ?: get_option('siteurl') ?: get_site_url()));

        $headers = [
            'X-AIB-Site-Hash' => $site_hash
        ];

        if (!empty($this->plugin->options['api_token_v3'])) {
            $api_check_url = 'https://advaipbl.com/wp-json/aib-api/v3/scanner/check-ip?ip=' . $server_ip . '&v=' . ADVAIPBL_VERSION;
            $headers = $this->plugin->get_api_auth_headers($this->plugin->options['api_token_v3']);
        }

        $response = wp_remote_get($api_check_url, [
            'timeout' => 5,
            'headers' => $headers
        ]);

        if (is_wp_error($response)) {
            $aib_status = 'error';
            $aib_detail = __('API Error', 'advanced-ip-blocker');
        } else {
            $data = json_decode(wp_remote_retrieve_body($response), true);
            if (isset($data['listed']) && $data['listed'] === true) {
                $aib_status = 'listed';
                $results['status'] = 'blacklisted';
            }
        }

        $results['checks']['aib'] = [
            'label' => __('AIB Community Network', 'advanced-ip-blocker'),
            'status' => $aib_status,
            'detail' => $aib_detail
        ];

        $local_status = 'clean';
        if (isset($this->plugin->community_manager) && $this->plugin->community_manager->is_ip_blocked($server_ip)) {
            $local_status = 'listed';
        }
        $results['checks']['local_db'] = [
            'label' => __('Local Firewall Database', 'advanced-ip-blocker'),
            'status' => $local_status,
            'detail' => $local_status === 'listed' ? __('Blocked locally (Aggregated)', 'advanced-ip-blocker') : ''
        ];

        $spamhaus_status = 'skipped';
        if (! empty($this->plugin->options['enable_spamhaus_asn']) && isset($this->plugin->asn_manager)) {
            $location = $this->plugin->geolocation_manager->fetch_location($server_ip);
            $asn = $this->plugin->asn_manager->extract_asn_from_data($location);

            if ($asn) {
                $spamhaus_list = get_option('advaipbl_spamhaus_asn_list', []);
                if (in_array($asn, $spamhaus_list, true)) {
                    $spamhaus_status = 'listed';
                    $results['status'] = 'blacklisted';
                } else {
                    $spamhaus_status = 'clean';
                }
            } else {
                $spamhaus_status = 'unknown';
            }
        }
        $results['checks']['spamhaus'] = [
            'label' => __('Spamhaus ASN DROP', 'advanced-ip-blocker'),
            'status' => $spamhaus_status
        ];

        $abuse_status = 'skipped';
        if (! empty($this->plugin->options['enable_abuseipdb']) && ! empty($this->plugin->options['abuseipdb_api_key'])) {
            $check = $this->plugin->abuseipdb_manager->check_ip($server_ip);
            if ($check && isset($check['score'])) {
                if ($check['score'] > 0) {
                    $abuse_status = ($check['score'] > 20) ? 'listed' : 'warning';
                    if ($check['score'] > 20) {
                        $results['status'] = 'blacklisted';
                    }
                } else {
                    $abuse_status = 'clean';
                }
                $results['checks']['abuseipdb'] = [
                    'label' => __('AbuseIPDB', 'advanced-ip-blocker'),
                    'status' => $abuse_status,

                    /* translators: %s is a placeholder */
                    'detail' => sprintf(__('Score: %d%%', 'advanced-ip-blocker'), $check['score'])
                ];
            }
        } else {
            $results['checks']['abuseipdb'] = [
                'label' => __('AbuseIPDB', 'advanced-ip-blocker'),
                'status' => 'skipped',
                'detail' => __('API Key not configured', 'advanced-ip-blocker')
            ];
        }

        return $results;
    }

    /**
     * Executes a full scan (Local + Server Reputation + Vulnerabilities) and sends an HTML report via email.
     * @param string $to_email Destination email address.
     * @param bool   $is_manual Whether the scan was triggered manually.
     */
    public function run_full_scan_and_email($to_email, $is_manual = false)
    {
        if (empty($to_email)) {
            $configured_email = $this->plugin->options['scan_notification_email'] ?? '';
            $to_email = !empty($configured_email) ? $configured_email : get_option('admin_email');
        }

        $local_scan = $this->run_local_scan();
        $server_rep = $this->check_server_reputation();
        $vulns = $this->check_vulnerabilities_via_api();

        if (! $is_manual) {
            $trigger = $this->plugin->options['scan_email_trigger'] ?? 'any_issue';

            $has_vuln_or_critical = false;
            $has_any_issue = false;

            if ($vulns['status'] === 'vulnerable' || $vulns['status'] === 'error') {
                $has_vuln_or_critical = true;
            }
            if ($server_rep['status'] === 'blacklisted' || $server_rep['status'] === 'error') {
                $has_vuln_or_critical = true;
            }

            // Evaluate Environment Criticals (also severe enough for agency alert)
            if ($local_scan['php']['status'] === 'critical' || $local_scan['wordpress']['status'] === 'critical' || $local_scan['debug_mode']['status'] === 'critical' || $local_scan['ssl']['status'] === 'critical') {
                $has_vuln_or_critical = true;
            }

            if ($has_vuln_or_critical) {
                $has_any_issue = true;
            } else {
                if ($local_scan['updates']['status'] !== 'good' && $local_scan['updates']['status'] !== 'skipped') {
                    $has_any_issue = true;
                }
                if ($local_scan['php']['status'] !== 'good' && $local_scan['php']['status'] !== 'skipped') {
                    $has_any_issue = true;
                }
                if ($local_scan['wordpress']['status'] !== 'good' && $local_scan['wordpress']['status'] !== 'skipped') {
                    $has_any_issue = true;
                }
                if ($local_scan['ssl']['status'] !== 'good' && $local_scan['ssl']['status'] !== 'skipped') {
                    $has_any_issue = true;
                }
                if ($local_scan['debug_mode']['status'] !== 'good' && $local_scan['debug_mode']['status'] !== 'skipped') {
                    $has_any_issue = true;
                }
            }

            if ($trigger === 'vulnerabilities_only' && !$has_vuln_or_critical) {
                return; // Agency mode: silent unless strictly critical
            }

            if ($trigger === 'any_issue' && !$has_any_issue) {
                return;
            }
        }

        $site_url = (string) (get_option('home') ?: get_option('siteurl') ?: get_site_url());
        $date = date_i18n(get_option('date_format') . ' ' . get_option('time_format'));

        /* translators: %s is a placeholder */
        $subject = sprintf(__('[%1$s] DeepScan Security Report - %2$s', 'advanced-ip-blocker'), get_bloginfo('name'), $date);
        $template_title = __('Security Scan Report', 'advanced-ip-blocker');

        ob_start();
        ?>
        <p><?php

        /* translators: %s is a placeholder */
        printf(esc_html__('Site: %s', 'advanced-ip-blocker'), '<strong>' . esc_html($site_url) . '</strong>');
        ?><br>
        <?php

        /* translators: %s is a placeholder */
        printf(esc_html__('Date: %s', 'advanced-ip-blocker'), esc_html($date));
        ?></p>

        <!-- Pending Updates (New Section) -->
        <?php if ($local_scan['updates']['plugins'] > 0 || $local_scan['updates']['themes'] > 0): ?>
            <h3 style="margin-top: 20px; border-bottom: 1px solid #d63638; padding-bottom: 10px; color: #d63638;"><?php esc_html_e('Pending Updates', 'advanced-ip-blocker'); ?></h3>
            <p><strong><?php

                /* translators: %s is a placeholder */
                printf(esc_html__('Warning: Found %1$d outdated plugins and %2$d outdated themes.', 'advanced-ip-blocker'), absint($local_scan['updates']['plugins']), absint($local_scan['updates']['themes']));
            ?></strong></p>
            
            <ul style="color: #d63638;">
                <?php

                if (!empty($local_scan['updates']['plugin_details'])) {
                    foreach ($local_scan['updates']['plugin_details'] as $slug => $data) {
                        $new_version = is_object($data) ? $data->new_version : ($data['new_version'] ?? '?');

                        /* translators: %s is a placeholder */
                        echo '<li>' . sprintf(esc_html__('Plugin: %1$s (New: %2$s)', 'advanced-ip-blocker'), esc_html($slug), esc_html($new_version)) . '</li>';
                    }
                }

            if (!empty($local_scan['updates']['theme_details'])) {
                foreach ($local_scan['updates']['theme_details'] as $slug => $data) {
                    $new_version = is_object($data) ? $data->new_version : ($data['new_version'] ?? '?');

                    /* translators: %s is a placeholder */
                    echo '<li>' . sprintf(esc_html__('Theme: %1$s (New: %2$s)', 'advanced-ip-blocker'), esc_html($slug), esc_html($new_version)) . '</li>';
                }
            }
            ?>
            </ul>
        <?php else: ?>
            <h3 style="margin-top: 20px; border-bottom: 1px solid #00a32a; padding-bottom: 10px; color: #00a32a;"><?php esc_html_e('Updates Status', 'advanced-ip-blocker'); ?></h3>
            <p style="color: #00a32a;"><?php esc_html_e('All plugins and themes are up to date.', 'advanced-ip-blocker'); ?></p>
        <?php endif; ?>

        <!-- Environment Health -->
        <h3 style="margin-top: 20px; border-bottom: 1px solid #eee; padding-bottom: 10px;"><?php esc_html_e('Environment Health', 'advanced-ip-blocker'); ?></h3>
        <table style="width: 100%; border-collapse: collapse; margin-top: 10px;">
            <tr>
                <td style="padding: 8px; border-bottom: 1px solid #f0f0f1;">PHP Version</td>
                <td style="padding: 8px; border-bottom: 1px solid #f0f0f1;">
                    <?php echo esc_html($local_scan['php']['current']); ?>
                    <span style="display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; color: #fff; background-color: <?php echo($local_scan['php']['status'] === 'good' ? '#00a32a' : ($local_scan['php']['status'] === 'warning' ? '#dba617' : '#d63638')); ?>;">
                        <?php echo esc_html(strtoupper($local_scan['php']['status'])); ?>
                    </span>
                </td>
            </tr>
            <tr>
                <td style="padding: 8px; border-bottom: 1px solid #f0f0f1;">WordPress</td>
                <td style="padding: 8px; border-bottom: 1px solid #f0f0f1;">
                    <?php echo esc_html($local_scan['wordpress']['current']); ?>
                    <span style="display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; color: #fff; background-color: <?php echo($local_scan['wordpress']['status'] === 'good' ? '#00a32a' : ($local_scan['wordpress']['status'] === 'warning' ? '#dba617' : '#d63638')); ?>;">
                        <?php echo esc_html(strtoupper($local_scan['wordpress']['status'])); ?>
                    </span>
                </td>
            </tr>
             <tr>
                <td style="padding: 8px; border-bottom: 1px solid #f0f0f1;">SSL</td>
                <td style="padding: 8px; border-bottom: 1px solid #f0f0f1;">
                    <span style="display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; color: #fff; background-color: <?php echo($local_scan['ssl']['status'] === 'good' ? '#00a32a' : ($local_scan['ssl']['status'] === 'warning' ? '#dba617' : '#d63638')); ?>;">
                        <?php echo esc_html(strtoupper($local_scan['ssl']['status'])); ?>
                    </span>
                </td>
            </tr>
             <tr>
                <td style="padding: 8px; border-bottom: 1px solid #f0f0f1;">Debug Mode</td>
                <td style="padding: 8px; border-bottom: 1px solid #f0f0f1;">
                    <span style="display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; color: #fff; background-color: <?php echo($local_scan['debug_mode']['status'] === 'good' ? '#00a32a' : ($local_scan['debug_mode']['status'] === 'warning' ? '#dba617' : '#d63638')); ?>;">
                        <?php echo esc_html(strtoupper($local_scan['debug_mode']['status'])); ?>
                    </span>
                </td>
            </tr>
        </table>

        <!-- Server Reputation -->
        <h3 style="margin-top: 25px; border-bottom: 1px solid #eee; padding-bottom: 10px;"><?php esc_html_e('Server IP Reputation', 'advanced-ip-blocker'); ?></h3>
        <p><?php

        /* translators: %s is a placeholder */
        printf(esc_html__('Server IP: %s', 'advanced-ip-blocker'), esc_html($server_rep['ip']));
        ?></p>
        <table style="width: 100%; border-collapse: collapse; margin-top: 10px;">
            <?php foreach ($server_rep['checks'] as $check) : ?>
            <tr>
                <td style="padding: 8px; border-bottom: 1px solid #f0f0f1;"><?php echo esc_html($check['label']); ?></td>
                <td style="padding: 8px; border-bottom: 1px solid #f0f0f1;">
                    <?php
                    $badge_bg = ($check['status'] === 'clean') ? '#00a32a' : (($check['status'] === 'skipped') ? '#2271b1' : '#d63638');
                ?>
                    <span style="display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; color: #fff; background-color: <?php echo esc_attr($badge_bg); ?>;">
                        <?php echo esc_html(strtoupper($check['status'])); ?>
                    </span>
                    <?php if (!empty($check['detail'])) {
                        echo ' <small>(' . esc_html($check['detail']) . ')</small>';
                    } ?>
                </td>
            </tr>
            <?php endforeach; ?>
        </table>
        
        <!-- Vulnerabilities -->
        <h3 style="margin-top: 25px; border-bottom: 1px solid #eee; padding-bottom: 10px;"><?php esc_html_e('Vulnerabilities', 'advanced-ip-blocker'); ?></h3>
        <?php if ($vulns['status'] === 'clean') : ?>
            <p style="color: #00a32a;"><strong><?php esc_html_e('No known vulnerabilities found in your plugins/themes.', 'advanced-ip-blocker'); ?></strong></p>
        <?php elseif ($vulns['status'] === 'error') : ?>
             <p style="color: #dba617;"><strong><?php esc_html_e('Could not check vulnerabilities (API Error).', 'advanced-ip-blocker'); ?></strong></p>
        <?php else : ?>
            <p style="color: #d63638;"><strong><?php

            /* translators: %s is a placeholder */
            printf(esc_html__('Found %d vulnerabilities!', 'advanced-ip-blocker'), intval($vulns['count']));
            ?></strong></p>
            <?php foreach ($vulns['details'] as $slug => $info) :

                $v = is_array($info) ? $info : [];
                $title = $v['title'] ?? __('Unknown Vulnerability', 'advanced-ip-blocker');
                $severity = $v['severity'] ?? 'Unknown';
                $cve = $v['cve'] ?? '';
                $cve_link = $v['cve_link'] ?? '';
                $description = $v['description'] ?? '';
                $fix = $v['fix'] ?? __('No fix details available.', 'advanced-ip-blocker');

                $severity_color = '#dba617';
                if (stripos($severity, 'High') !== false || stripos($severity, 'Critical') !== false) {
                    $severity_color = '#d63638';
                }
                ?>
                <div style="margin-bottom: 20px; border-left: 4px solid <?php echo esc_attr($severity_color); ?>; padding-left: 15px;">
                    <p style="margin: 0 0 5px 0;"><strong><?php echo esc_html($slug); ?></strong></p>
                    <p style="margin: 0 0 5px 0; font-size: 14px; color: #333;"><strong><?php echo esc_html($title); ?></strong></p>
                    
                    <p style="margin: 0 0 5px 0; font-size: 12px;">
                        <span style="background-color: <?php echo esc_attr($severity_color); ?>; color: #fff; padding: 2px 6px; border-radius: 3px; font-weight: bold;"><?php echo esc_html($severity); ?></span>
                        <?php if ($cve): ?>
                            &nbsp; <a href="<?php echo esc_url($cve_link); ?>" target="_blank" style="color: #0073aa; text-decoration: none;"><?php echo esc_html($cve); ?></a>
                        <?php endif; ?>
                    </p>

                    <?php if ($description): ?>
                        <p style="margin: 5px 0; font-size: 13px; color: #666; font-style: italic;">
                            <?php echo wp_kses_post($description); ?>
                        </p>
                    <?php endif; ?>

                    <p style="margin: 5px 0; font-size: 12px;">
                        <strong><?php esc_html_e('Remediation:', 'advanced-ip-blocker'); ?></strong> <?php echo esc_html($fix); ?>
                    </p>
                </div>
            <?php endforeach; ?>
        <?php endif; ?>

        <?php
        $content_html = ob_get_clean();

        if (isset($this->plugin->notification_manager)) {
            $body = $this->plugin->notification_manager->get_html_email_template($template_title, $content_html);

            add_filter('wp_mail_content_type', [$this->plugin->notification_manager, 'set_html_mail_content_type']);

            wp_mail($to_email, $subject, $body);

            remove_filter('wp_mail_content_type', [$this->plugin->notification_manager, 'set_html_mail_content_type']);
        } else {
            $body = $content_html;
            wp_mail($to_email, $subject, $body);
        }
    }

    /**
     * Checks proxy header configuration and accidental proxy IP whitelisting.
     *
     * @return array
     */
    private function check_proxy_and_whitelist_health()
    {
        $remote_addr = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '';
        $client_ip   = $this->plugin->get_client_ip();
        $has_cf_hdr  = !empty($_SERVER['HTTP_CF_CONNECTING_IP']);
        $trusted_raw = trim((string) ($this->plugin->options['trusted_proxies'] ?? ''));

        if ($has_cf_hdr && empty($trusted_raw)) {
            return [
                'status'  => 'warning',
                'message' => __('Cloudflare header (CF-Connecting-IP) detected, but Trusted Proxies is empty. Use Quick Add -> Cloudflare so visitor IPs are resolved accurately.', 'advanced-ip-blocker'),
            ];
        }

        if (!empty($remote_addr) && $remote_addr !== $client_ip) {
            $whitelist_raw = get_option(ADVAIPBL_Main::OPTION_WHITELIST, '');
            if (is_array($whitelist_raw)) {
                $whitelist_entries = $whitelist_raw;
            } else {
                $whitelist_entries = array_filter(array_map('trim', explode("\n", (string) $whitelist_raw)));
            }

            foreach ($whitelist_entries as $entry) {
                $entry_ip = trim(explode('#', (string) $entry)[0]);
                if (!empty($entry_ip) && $entry_ip === $remote_addr) {
                    return [
                        'status'  => 'critical',
                        'message' => __('Your reverse proxy / CDN IP is listed in the general IP Whitelist. This can cause the firewall to bypass automatic blocking.', 'advanced-ip-blocker'),
                    ];
                }
            }
        }

        return [
            'status'  => 'good',
            'message' => __('Visitor IP detection and Trusted Proxies configuration look healthy.', 'advanced-ip-blocker'),
        ];
    }

    /**
     * Detects other active WordPress firewall/WAF plugins that may conflict.
     *
     * @return array
     */
    private function check_security_plugin_conflicts()
    {
        $active_plugins = (array) get_option('active_plugins', []);
        if (is_multisite()) {
            $network_plugins = array_keys((array) get_site_option('active_sitewide_plugins', []));
            $active_plugins  = array_unique(array_merge($active_plugins, $network_plugins));
        }

        $known_firewalls = [
            'wordfence/wordfence.php'                             => 'Wordfence Security',
            'better-wp-security/better-wp-security.php'           => 'Solid Security (iThemes)',
            'ithemes-security-pro/ithemes-security-pro.php'       => 'Solid Security Pro',
            'all-in-one-wp-security-and-firewall/wp-security.php' => 'All-In-One Security (AIOS)',
            'sucuri-scanner/sucuri.php'                           => 'Sucuri Security',
            'ninjafirewall/ninjafirewall.php'                     => 'NinjaFirewall',
            'malcare-security/malcare.php'                        => 'MalCare Security',
            'wp-cerber/wp-cerber.php'                             => 'WP Cerber Security',
        ];

        $found = [];
        foreach ($known_firewalls as $slug => $label) {
            if (in_array($slug, $active_plugins, true)) {
                $found[] = $label;
            }
        }

        if (!empty($found)) {
            return [
                'status'  => 'warning',
                'plugins' => $found,
                'message' => sprintf(
                    /* translators: %s: comma-separated list of security plugin names */
                    __('Other firewall/security plugins active: %s. Running multiple WAFs simultaneously can cause 403 conflicts or unexpected bypasses.', 'advanced-ip-blocker'),
                    implode(', ', $found)
                ),
            ];
        }

        return [
            'status'  => 'good',
            'plugins' => [],
            'message' => __('No conflicting WordPress firewall plugins detected.', 'advanced-ip-blocker'),
        ];
    }

    /**
     * Checks internal plugin tables, FIM engine availability, GeoIP mode, OPcache, and WP-Cron.
     *
     * @return array
     */
    private function check_internal_modules_health()
    {
        global $wpdb;
        $issues = [];

        $table_blocked = $wpdb->prefix . 'advaipbl_blocked_ips';
        $table_audit   = $wpdb->prefix . 'advaipbl_activity_log';
        $blocked_ok    = ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table_blocked)) === $table_blocked); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $audit_ok      = ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table_audit)) === $table_audit); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

        if (!$blocked_ok || !$audit_ok) {
            $issues[] = __('One or more core database tables are missing.', 'advanced-ip-blocker');
        }

        if (null === $this->plugin->fim_engine) {
            $issues[] = __('FIM Malware Scanner engine (class-advaipbl-fim-engine.php) is unavailable (likely quarantined by server AV).', 'advanced-ip-blocker');
        }

        $opcache_enabled = function_exists('opcache_get_status') && is_array(@opcache_get_status(false));
        if (!$opcache_enabled) {
            $issues[] = __('PHP OPcache is not enabled (recommended for optimal WAF speed).', 'advanced-ip-blocker');
        }

        if (!empty($issues)) {
            return [
                'status'  => (!$blocked_ok || !$audit_ok) ? 'critical' : 'warning',
                'message' => implode(' ', $issues),
            ];
        }

        return [
            'status'  => 'good',
            'message' => __('Core tables, FIM module, and PHP OPcache are active and healthy.', 'advanced-ip-blocker'),
        ];
    }

    /**
     * Builds an anonymized plain-text diagnostic report suitable for support forums.
     *
     * @param array $scan_data Results returned by run_local_scan().
     * @return string
     */
    public function get_anonymized_support_report(array $scan_data)
    {
        $opts = $this->plugin->options;
        $opcache_enabled = function_exists('opcache_get_status') && is_array(@opcache_get_status(false));
        $geoip_method = $opts['geolocation_method'] ?? 'api';
        $manual_rules = 0;
        $cloud_rules = 0;
        if (isset($this->plugin->rules_engine)) {
            foreach ($this->plugin->rules_engine->get_rules() as $rule) {
                $rule_id = (string) ($rule['id'] ?? '');
                if (strpos($rule_id, 'ar_zd_') === 0 || !empty($rule['is_cloud']) || (($rule['source'] ?? '') === 'cloud')) {
                    $cloud_rules++;
                } else {
                    $manual_rules++;
                }
            }
        }

        $server_software = isset($_SERVER['SERVER_SOFTWARE']) ? sanitize_text_field(wp_unslash($_SERVER['SERVER_SOFTWARE'])) : 'Not available';
        $php_sapi = function_exists('php_sapi_name') ? (string) php_sapi_name() : 'Unknown';
        $wp_mem = defined('WP_MEMORY_LIMIT') ? WP_MEMORY_LIMIT : 'Unknown';
        $php_mem = (string) ini_get('memory_limit');
        $max_exec = (string) ini_get('max_execution_time');

        $lines = [
            '=== Advanced IP Blocker - Anonymized Diagnostic Report ===',
            'Plugin Version: ' . (defined('ADVAIPBL_VERSION') ? ADVAIPBL_VERSION : 'Unknown'),
            'WordPress Version: ' . ($scan_data['wordpress']['current'] ?? get_bloginfo('version')),
            'Web Server: ' . $server_software,
            'PHP Version: ' . ($scan_data['php']['current'] ?? phpversion()) . ' (' . $php_sapi . ')',
            'Memory Limit: WP ' . $wp_mem . ' / PHP ' . $php_mem . ' (Max Exec: ' . $max_exec . 's)',
            'Database: ' . ($scan_data['database']['current'] ?? 'Unknown'),
            'PHP OPcache: ' . ($opcache_enabled ? 'Enabled' : 'Disabled'),
            'Object Cache: ' . (wp_using_ext_object_cache() ? 'External' : 'Default'),
            'WP-Cron: ' . ((defined('DISABLE_WP_CRON') && DISABLE_WP_CRON) ? 'Disabled (System Cron)' : 'Enabled'),
            'WP_DEBUG: ' . ((defined('WP_DEBUG') && WP_DEBUG) ? 'Enabled' : 'Disabled'),
            'Multisite: ' . (is_multisite() ? 'Yes' : 'No'),
            'Cloudflare Header Detected: ' . (!empty($_SERVER['HTTP_CF_CONNECTING_IP']) ? 'Yes' : 'No'),
            'Trusted Proxies Configured: ' . (!empty(trim((string) ($opts['trusted_proxies'] ?? ''))) ? 'Yes' : 'No'),
            'Proxy Health: ' . ($scan_data['proxy_health']['status'] ?? 'unknown'),
            'Security Plugin Conflicts: ' . (!empty($scan_data['plugin_conflicts']['plugins']) ? implode(', ', $scan_data['plugin_conflicts']['plugins']) : 'None'),
            'FIM Engine Loaded: ' . (null !== $this->plugin->fim_engine ? 'Yes' : 'No (Quarantined/Missing)'),
            'GeoIP Method: ' . $geoip_method,
            'Modules: WAF=' . (!empty($opts['enable_waf']) ? 'ON' : 'OFF')
                . ', ZeroDay=' . (!empty($opts['enable_intelligent_waf']) ? 'ON' : 'OFF')
                . ', RateLimit=' . (!empty($opts['rate_limiting_enable']) ? 'ON' : 'OFF')
                . ', GeoBlock=' . (!empty($opts['enable_geoblocking']) ? 'ON' : 'OFF')
                . ', GeoChallenge=' . (!empty($opts['enable_geo_challenge']) ? 'ON' : 'OFF')
                . ', AutoPanic=' . ($opts['under_attack_mode'] ?? 'off')
                . ', CloudflareSync=' . (!empty($opts['enable_cloudflare']) ? 'ON' : 'OFF')
                . ', HtaccessSync=' . ((!empty($opts['enable_htaccess_write']) || !empty($opts['enable_htaccess_ip_blocking'])) ? 'ON' : 'OFF')
                . ', FIM=' . (!empty($opts['enable_fim']) ? 'ON' : 'OFF')
                . ', 2FA=' . (!empty($opts['enable_2fa']) ? 'ON' : 'OFF'),
            'Advanced Rules: ' . ($manual_rules + $cloud_rules) . ' (Manual: ' . $manual_rules . ', Cloud Zero-Day: ' . $cloud_rules . ')',
        ];

        return implode("\n", $lines);
    }
}
