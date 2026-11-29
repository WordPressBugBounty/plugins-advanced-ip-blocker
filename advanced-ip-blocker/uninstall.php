<?php
/**
 * Fired when the plugin is uninstalled.
 * This script must be self-contained and not rely on any plugin code.
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}



function advaipbl_uninstall_recursive_rmdir( $dir ) {
    if (!is_dir($dir)) return;
    $files = array_diff( scandir( $dir ), array( '.', '..' ) );
    foreach ( $files as $file ) {
        // phpcs:ignore WordPress.WP.AlternativeFunctions
        ( is_dir( "$dir/$file" ) ) ? advaipbl_uninstall_recursive_rmdir( "$dir/$file" ) : unlink( "$dir/$file" );
    }
    // phpcs:ignore WordPress.WP.AlternativeFunctions
    rmdir( $dir );
}

if (!function_exists('advaipbl_uninstall_cf_req')) {
    function advaipbl_uninstall_cf_req($method, $endpoint, $token, $timeout = 10) {
        $url = 'https://api.cloudflare.com/client/v4/' . $endpoint;
        $args = [
            'method' => $method,
            'headers' => [
                'Authorization' => 'Bearer ' . $token,
                'Content-Type' => 'application/json',
            ],
            'timeout' => $timeout,
        ];
        $resp = wp_remote_request($url, $args);
        if (is_wp_error($resp)) return false;
        return json_decode(wp_remote_retrieve_body($resp), true);
    }
}


function advaipbl_process_site_uninstallation() {
    global $wpdb;

    
    // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
    $settings_option = get_option( 'advaipbl_settings' );
    
    $should_delete = is_array( $settings_option ) && isset( $settings_option['delete_data_on_uninstall'] ) && (bool) $settings_option['delete_data_on_uninstall'];

    if ( $should_delete ) {

        
        $advaipbl_api_token = trim((string) ($settings_option['api_token_v3'] ?? ''));
        if (!empty($advaipbl_api_token)) {
            if (strpos($advaipbl_api_token, 'aib_live_') === 0) {
                $advaipbl_host = strtolower(trim((string) wp_parse_url(home_url(), PHP_URL_HOST)));
                $advaipbl_host = rtrim((string) preg_replace('/^www\./', '', $advaipbl_host), '.');
                $advaipbl_site_hash = $advaipbl_host !== '' ? hash('sha256', $advaipbl_host) : '';

                wp_safe_remote_post('https://app.advaipbl.com/api/v4/sites/disconnect', [
                    'headers' => [
                        'Authorization'   => 'Bearer ' . $advaipbl_api_token,
                        'X-AIB-Site-Hash' => $advaipbl_site_hash,
                        'Accept'          => 'application/json',
                    ],
                    'timeout'     => 5,
                    'redirection' => 0,
                    'blocking'    => false,
                ]);
            } else {
                wp_remote_post('https://advaipbl.com/wp-json/aib-api/v3/unregister?v=' . get_option('advaipbl_version_installed', 'unknown'), [
                    'headers' => [
                        'Authorization' => 'Bearer ' . $advaipbl_api_token,
                        'X-AIB-Auth'    => 'Bearer ' . $advaipbl_api_token,
                        'Content-Type'  => 'application/json',
                        'Accept'        => 'application/json',
                    ],
                    'timeout'  => 10,
                    'blocking' => false,
                ]);
            }
        }

        
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
        $tables_to_drop = [
            'advaipbl_logs', 'advaipbl_notifications_queue', 'advaipbl_ip_scores',
            'advaipbl_request_log', 'advaipbl_malicious_signatures', 'advaipbl_cache',
            'advaipbl_blocked_ips', 'advaipbl_endpoint_lockdowns', 'advaipbl_pending_reports', 'advaipbl_community_ips',
            'advaipbl_activity_log', 'advaipbl_quarantine'
        ];
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
        foreach ( $tables_to_drop as $table_name ) {
            $full_table_name = $wpdb->prefix . $table_name;
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
            $wpdb->query( "DROP TABLE IF EXISTS `{$full_table_name}`" );
        }

        
        if ( ! empty( $settings_option['enable_cloudflare'] ) && '1' === $settings_option['enable_cloudflare'] &&
             ! empty( $settings_option['cf_api_token'] ) && ! empty( $settings_option['cf_zone_id'] ) ) {
            
            // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
            if ( function_exists( 'set_time_limit' ) ) {
                // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged
                @set_time_limit( 300 );
            }

            $advaipbl_cf_token = $settings_option['cf_api_token'];
            $advaipbl_cf_zone  = $settings_option['cf_zone_id'];

            $page = 1;
            $advaipbl_has_more = true;
            $advaipbl_rules_to_delete = [];

            while ($advaipbl_has_more) {
                $advaipbl_res = advaipbl_uninstall_cf_req('GET', "zones/{$advaipbl_cf_zone}/firewall/access_rules/rules?per_page=100&page={$page}", $advaipbl_cf_token, 10);
                if (!$advaipbl_res || empty($advaipbl_res['result'])) {
                    $advaipbl_has_more = false;
                    break;
                }

                foreach ($advaipbl_res['result'] as $advaipbl_rule) {
                    if (isset($advaipbl_rule['notes']) && strpos($advaipbl_rule['notes'], '[AIB]') !== false) {
                        $advaipbl_rules_to_delete[] = $advaipbl_rule['id'];
                    }
                }

                $advaipbl_total_pages = $advaipbl_res['result_info']['total_pages'] ?? 1;
                if ($page >= $advaipbl_total_pages) $advaipbl_has_more = false;
                else $page++;
            }

            foreach ($advaipbl_rules_to_delete as $advaipbl_rule_id) {
                advaipbl_uninstall_cf_req('DELETE', "zones/{$advaipbl_cf_zone}/firewall/access_rules/rules/{$advaipbl_rule_id}", $advaipbl_cf_token, 5);
                usleep( 30000 );
            }
        }

        
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
        $options_to_delete = [            
            'advaipbl_settings',
            'advaipbl_waf_rules',
            'advaipbl_blocked_asns',
            'advaipbl_whitelisted_asns',
            'advaipbl_blocked_user_agents',
            'advaipbl_whitelisted_user_agents',
            'advaipbl_ips_whitelist',
            'advaipbl_honeypot_urls',
            'advaipbl_advanced_rules',
            'advaipbl_remote_notices',
            'advaipbl_dismissed_notices',
            'advaipbl_advanced_rules_metrics',
            'advaipbl_challenge_stats',
            'advaipbl_zeroday_waf_rules',
            'advaipbl_zeroday_waf_last_sync',
            'advaipbl_zeroday_waf_version',
            'advaipbl_advanced_zeroday_waf_last_sync',
            'advaipbl_advanced_zeroday_waf_version',
            'advaipbl_fim_signatures',
            'advaipbl_fim_signatures_raw',
            'advaipbl_fim_signatures_regex',
            'advaipbl_fim_signatures_domains',
            'advaipbl_fim_signatures_md5',
            'advaipbl_fim_signatures_sha256',
            'advaipbl_fim_signatures_split',
            'advaipbl_fim_signatures_version',
            'advaipbl_fim_signatures_last_sync',                        
            'advaipbl_db_version',
            'advaipbl_version_installed',
            'advaipbl_run_setup_wizard',
            'advaipbl_admin_ip_whitelist_trigger',
            'advaipbl_usm_sessions_per_page',
            'advaipbl_telemetry_notice_dismissed',
            'advaipbl_ip_table_migration_complete',
            'advaipbl_legacy_options_cleaned',
            'advaipbl_autoload_version',
            'advaipbl_spamhaus_asn_list',
            'advaipbl_spamhaus_last_update',
            'advaipbl_spamhaus_drop_list',
            'advaipbl_ai_bot_ips',
            'advaipbl_bot_ips',
            'advaipbl_last_cron_ip',                       
            'advaipbl_community_blocklist',
            'advaipbl_community_last_update',
            'advaipbl_network_degraded',                        
            'advaipbl_db_cidrs_cache',                        
            'advaipbl_blocked_ips_manual',
            'advaipbl_blocked_ips_404',
            'advaipbl_blocked_ips_403',
            'advaipbl_blocked_ips_login',
            'advaipbl_blocked_ips_geoblock',
            'advaipbl_blocked_ips_honeypot',
            'advaipbl_blocked_ips_user_agent',
            'advaipbl_blocked_ips_waf',
            'advaipbl_blocked_ips_threat_score',
            'advaipbl_blocked_ips_rate_limit',
            'advaipbl_blocked_ips_asn',
            'advaipbl_blocked_ips_xmlrpc_block',
            'advaipbl_ips_bloqueadas_manual',
            'advaipbl_ips_bloqueadas_404',
            'advaipbl_ips_bloqueadas_403',
            'advaipbl_ips_bloqueadas_login',
            'advaipbl_ips_bloqueadas_geoblock',
            'advaipbl_ips_bloqueadas_honeypot',
            'advaipbl_ips_bloqueadas_user_agent',
            'advaipbl_ips_bloqueadas_waf',
            'advaipbl_ips_bloqueadas_threat_score',
            'advaipbl_ips_bloqueadas_rate_limit',
            'advaipbl_ips_bloqueadas_asn',
            'advaipbl_ips_bloqueadas_xmlrpc_block',            
            'advanced-ip-blocker_ips_bloqueadas_404',
            'advanced-ip-blocker_ips_bloqueadas_403',
            'advanced-ip-blocker_ips_bloqueadas_login',
            'advanced-ip-blocker_ips_bloqueadas_honeypot',
            'advanced-ip-blocker_ips_bloqueadas_user_agent',
            'advanced-ip-blocker_settings',
            'advanced-ip-blocker_blocked_user_agents',
            'advanced-ip-blocker_whitelisted_user_agents',
            'advanced-ip-blocker_ips_whitelist',
            'advanced-ip-blocker_ips_bloqueadas_manual',
            'advanced-ip-blocker_honeypot_urls',            
            'advaipbl_fim_baseline_hashes',
            'advaipbl_fim_baseline_version',
            'advaipbl_fim_whitelist',
            'advaipbl_fim_history',
            'advaipbl_vip_salt_modifier',            
            'advaipbl_security_headers',                        
            'advaipbl_flush_firewalls_needed',
            'advaipbl_telemetry_notice_dismissed',
            'advaipbl_legacy_options_cleaned',
            'advaipbl_ip_table_migration_complete',
            'advaipbl_loopback_secret',
            'advaipbl_live_feed_token',
            'advaipbl_usm_sessions_per_page',
        ];
        
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
        foreach ( $options_to_delete as $option_name ) {
            delete_option( $option_name );
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE `option_name` LIKE %s OR `option_name` LIKE %s", $wpdb->esc_like( 'advaipbl_' ) . '%', $wpdb->esc_like( 'advanced-ip-blocker_' ) . '%' ) );

        
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE `option_name` LIKE %s OR `option_name` LIKE %s", $wpdb->esc_like( '_transient_advaipbl_' ) . '%', $wpdb->esc_like( '_transient_timeout_advaipbl_' ) . '%' ) );

        // Clean up FIM signature chunks
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE `option_name` LIKE %s OR `option_name` LIKE %s OR `option_name` LIKE %s", $wpdb->esc_like('advaipbl_fim_signatures_raw_') . '%', $wpdb->esc_like('advaipbl_fim_signatures_regex_') . '%', $wpdb->esc_like('advaipbl_fim_signatures_domains_') . '%' ) );

        
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
        $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->usermeta} WHERE `meta_key` LIKE %s OR `meta_key` LIKE %s", $wpdb->esc_like( '_advaipbl_2fa_' ) . '%', $wpdb->esc_like( 'advaipbl_' ) . '%' ) );
    }

    
    // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
    $cron_hooks = [
        'advaipbl_purge_old_logs_event', 'advaipbl_send_summary_email',
        'advaipbl_update_spamhaus_list_event', 'advaipbl_send_telemetry_data_event',
        'advaipbl_threat_score_decay_event', 'advaipbl_signature_analysis_event',
        'advaipbl_update_geoip_db_event', 'advaipbl_cleanup_expired_cache_event',
        'advaipbl_scheduled_scan_event', 'advaipbl_daily_fim_scan',
        'advaipbl_cloudflare_cleanup_event',
        'advaipbl_update_community_list_event',
        'advaipbl_community_report_event_v2',
        'advaipbl_cloudflare_sync_event',
        'advaipbl_clear_expired_blocks_event',
        'advaipbl_update_ai_bot_lists_event',
        'advaipbl_update_bot_lists_event',
        'advaipbl_send_signature_summary_email',
        'advaipbl_aggregate_rules_metrics',
        'advaipbl_aggregate_challenge_metrics',
        'advaipbl_zeroday_sync_event',
        'advaipbl_zeroday_version_check_event',
        'advaipbl_advanced_zeroday_sync_event',
        'advaipbl_advanced_zeroday_version_check_event',
        'advaipbl_fim_signatures_sync_event',
        'advaipbl_fim_signatures_version_check_event',
        'advaipbl_fetch_notices_event',
        'advaipbl_daily_notices_sync'
    ];
    // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
    foreach ($cron_hooks as $hook) {
        wp_clear_scheduled_hook($hook);
    }
}

// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
$advaipbl_global_settings = get_option( 'advaipbl_settings' );
// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
$advaipbl_global_should_delete = is_array($advaipbl_global_settings) && isset($advaipbl_global_settings['delete_data_on_uninstall']) && (bool) $advaipbl_global_settings['delete_data_on_uninstall'];

if ( is_multisite() ) {
    global $wpdb;
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
    $blogs = $wpdb->get_results( "SELECT blog_id FROM {$wpdb->blogs}", ARRAY_A );
    if ( $blogs ) {
        // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
        foreach ( $blogs as $blog ) {
            switch_to_blog( $blog['blog_id'] );
            advaipbl_process_site_uninstallation();
            restore_current_blog();
        }
    }
} else {
    advaipbl_process_site_uninstallation();
}

if ( $advaipbl_global_should_delete ) {
    
    // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
    $upload_dir = wp_upload_dir();
    
    
    // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
    $geoip_dir  = $upload_dir['basedir'] . '/advaipbl_geoip';
    if ( is_dir( $geoip_dir ) ) {
        advaipbl_uninstall_recursive_rmdir( $geoip_dir );
    }

    
    // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound
    $backup_dir = $upload_dir['basedir'] . '/advaipbl-backups';
    if ( is_dir( $backup_dir ) ) {
        advaipbl_uninstall_recursive_rmdir( $backup_dir );
    }

    
    $advaipbl_quarantine_dir = $upload_dir['basedir'] . '/advaipbl_quarantine';
    if ( is_dir( $advaipbl_quarantine_dir ) ) {
        advaipbl_uninstall_recursive_rmdir( $advaipbl_quarantine_dir );
    }
}

function advaipbl_uninstall_clean_htaccess() {
    $home    = set_url_scheme( get_option('home'), 'http' );
    $siteurl = set_url_scheme( get_option('siteurl'), 'http' );
    $abspath = wp_normalize_path( ABSPATH );
    $home_path = '';

    if ( ! empty($home) && 0 !== strcasecmp($home, $siteurl) ) {
        $wp_path_rel_to_home = trim(str_ireplace($home, '', $siteurl), '/');
        if ( '' !== $wp_path_rel_to_home ) {
            $rel_suffix = '/' . $wp_path_rel_to_home . '/';
            $pos = strripos($abspath, $rel_suffix);
            if ( false !== $pos ) {
                $home_path = trailingslashit(substr($abspath, 0, $pos));
            }
        }
    }

    if ( empty($home_path) ) {
        if ( ! function_exists('get_home_path') ) {
            if ( file_exists( ABSPATH . 'wp-admin/includes/file.php' ) ) {
                require_once ABSPATH . 'wp-admin/includes/file.php';
            }
        }
        $home_path = function_exists('get_home_path') ? get_home_path() : '';
        if ( empty($home_path) || '/' === $home_path ) {
            $home_path = ABSPATH;
        }
    }

    $htaccess_path = wp_normalize_path( trailingslashit($home_path) . '.htaccess' );

    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable
    if ( file_exists( $htaccess_path ) && is_writable( $htaccess_path ) ) {
        $advaipbl_content = file_get_contents( $htaccess_path );
        if ( false !== $advaipbl_content ) {
            $advaipbl_new_content = preg_replace( '/# BEGIN Advanced IP Blocker.*?# END Advanced IP Blocker\s*/s', '', $advaipbl_content );
            if ( null !== $advaipbl_new_content && $advaipbl_new_content !== $advaipbl_content ) {
                // phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
                file_put_contents( $htaccess_path, $advaipbl_new_content );
            }
        }
    }

    $upload_dir = wp_upload_dir();
    $advaipbl_uploads_htaccess_path = trailingslashit( $upload_dir['basedir'] ) . '.htaccess';
    // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable
    if ( file_exists( $advaipbl_uploads_htaccess_path ) && is_writable( $advaipbl_uploads_htaccess_path ) ) {
        $advaipbl_uploads_content = file_get_contents( $advaipbl_uploads_htaccess_path );
        if ( false !== $advaipbl_uploads_content ) {
            $advaipbl_new_uploads_content = preg_replace( '/# BEGIN Advanced IP Blocker - Block PHP in Uploads.*?# END Advanced IP Blocker - Block PHP in Uploads\s*/s', '', $advaipbl_uploads_content );
            if ( null !== $advaipbl_new_uploads_content && $advaipbl_new_uploads_content !== $advaipbl_uploads_content ) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
                file_put_contents( $advaipbl_uploads_htaccess_path, $advaipbl_new_uploads_content );
            }
        }
    }
}

advaipbl_uninstall_clean_htaccess();