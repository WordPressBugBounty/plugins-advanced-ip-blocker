<?php

if (! defined('ABSPATH')) {
    exit;
}

class ADVAIPBL_FIM_Engine
{
    private $plugin;

    public function __construct(ADVAIPBL_Main $plugin_instance)
    {
        $this->plugin = $plugin_instance;

        add_action('wp_ajax_advaipbl_fim_get_files', [$this, 'ajax_get_files']);
        add_action('wp_ajax_advaipbl_fim_scan_chunk', [$this, 'ajax_scan_chunk']);
        add_action('wp_ajax_advaipbl_fim_log_error', [$this, 'ajax_log_error']);
        add_action('wp_ajax_advaipbl_fim_get_updates', [$this, 'ajax_get_updates']);
        add_action('wp_ajax_advaipbl_fim_save_history', [$this, 'ajax_save_history']);
        add_action('wp_ajax_advaipbl_fim_get_history', [$this, 'ajax_get_history']);
        add_action('wp_ajax_advaipbl_fim_email_report', [$this, 'ajax_email_report']);
        add_action('wp_ajax_advaipbl_fim_add_whitelist', [$this, 'ajax_add_whitelist']);
        add_action('wp_ajax_advaipbl_fim_remove_whitelist', [$this, 'ajax_remove_whitelist']);
        add_action('wp_ajax_advaipbl_fim_get_whitelist_list', [$this, 'ajax_get_whitelist_list']);
        add_action('wp_ajax_advaipbl_fim_quarantine_file', [$this, 'ajax_quarantine_file']);
        add_action('wp_ajax_advaipbl_fim_restore_quarantine', [$this, 'ajax_restore_quarantine']);
        add_action('wp_ajax_advaipbl_fim_delete_quarantine', [$this, 'ajax_delete_quarantine']);
        add_action('wp_ajax_advaipbl_fim_get_quarantine_list', [$this, 'ajax_get_quarantine_list']);
    }

    /**
     * AJAX endpoint to gather the list of files and expected hashes.
     */
    public function ajax_get_files()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error(['message' => 'Unauthorized']);
        }

        $scan_type = isset($_POST['scan_type']) ? sanitize_text_field(wp_unslash($_POST['scan_type'])) : 'all';

        $warning = '';
        $split_type = get_option('advaipbl_fim_signatures_split');
        $signatures_exist = ($split_type === '1' || $split_type === '2') ? true : !empty(get_option('advaipbl_fim_signatures'));
        
        if (!$signatures_exist) {
            $sync_result = $this->plugin->sync_fim_signatures();
            if ($sync_result !== true) {
                $warning = __('Warning: Malware signatures could not be downloaded. The scan will run but malware detection will be skipped. Error: ', 'advanced-ip-blocker') . $sync_result;
            }
        }

        $raw_excluded_paths = $this->plugin->options['fim_excluded_paths'] ?? '';
        $excluded_paths = array_filter(array_map('trim', explode("\n", $raw_excluded_paths)));
        $default_exclusions = [
            'wp-content/uploads/advaipbl-backups/',
            'wp-content/uploads/redux/',
            'wp-content/uploads/wpforms/cache/'
        ];
        $excluded_paths = array_unique(array_merge($excluded_paths, $default_exclusions));

        $files_to_scan = [];

        if ($scan_type === 'deep_scan') {
            $abs_path = wp_normalize_path(trailingslashit(ABSPATH));
            $dangerous_extensions = ['php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar'];

            try {
                $iterator = new RecursiveIteratorIterator(
                    new RecursiveDirectoryIterator(ABSPATH, RecursiveDirectoryIterator::SKIP_DOTS),
                    RecursiveIteratorIterator::SELF_FIRST,
                    RecursiveIteratorIterator::CATCH_GET_CHILD
                );

                foreach ($iterator as $file) {
                    if ($file->isFile()) {
                        $ext = strtolower($file->getExtension());
                        if (in_array($ext, $dangerous_extensions, true)) {
                            $file_path_normalized = wp_normalize_path($file->getPathname());
                            $rel_path = str_replace($abs_path, '', $file_path_normalized);

                            if (strpos($rel_path, 'wp-content/uploads/advaipbl_quarantine') !== false) {
                                continue;
                            }

                            // Auto-ignore our own plugin to prevent false positives from security-related keywords
                            if (strpos($rel_path, 'wp-content/plugins/advanced-ip-blocker/') === 0 || strpos($rel_path, 'advanced-ip-blocker/') === 0) {
                                continue;
                            }

                            $is_excluded = false;
                            foreach ($excluded_paths as $ex) {
                                if (!empty($ex) && strpos($rel_path, $ex) !== false) {
                                    $is_excluded = true;
                                    break;
                                }
                            }
                            if ($is_excluded) {
                                continue;
                            }

                            $files_to_scan[] = [
                                'type' => 'deep_scan_file',
                                'path' => $file->getPathname(),
                                'rel_path' => $rel_path,
                                'expected_hash' => '',
                                'plugin_slug' => 'Deep Scan'
                            ];
                        }
                    }
                }
            } catch (Exception $e) {
            }

            wp_send_json_success(['files' => $files_to_scan, 'total' => count($files_to_scan), 'warning' => $warning]);

            return;
        }

        if (in_array($scan_type, ['all', 'core'])) {
            $core_checksums = $this->get_core_checksums();
            if (!is_wp_error($core_checksums) && is_array($core_checksums)) {
                $abs_path = trailingslashit(ABSPATH);

                $existing_entities = [];

                foreach ($core_checksums as $file => $hash) {
                    if (strpos($file, 'wp-content/languages/') === 0) {
                        continue;
                    }

                    if (strpos($file, 'wp-content/themes/') === 0 || strpos($file, 'wp-content/plugins/') === 0) {
                        $parts = explode('/', $file);

                        if (isset($parts[2])) {
                            $entity_path = $abs_path . 'wp-content/' . $parts[1] . '/' . $parts[2];

                            if (!isset($existing_entities[$entity_path])) {
                                $existing_entities[$entity_path] = file_exists($entity_path);
                            }

                            if (!$existing_entities[$entity_path]) {
                                continue;
                            }
                        }
                    }

                    $files_to_scan[] = [
                        'type' => 'core',
                        'path' => $abs_path . $file,
                        'rel_path' => $file,
                        'expected_hash' => $hash,
                        'plugin_slug' => ''
                    ];
                }
            }
        }

        if (in_array($scan_type, ['all', 'plugins'])) {
            $plugins = get_plugins();
            $wp_plugins_dir = trailingslashit(WP_PLUGIN_DIR);

            foreach ($plugins as $plugin_file => $plugin_data) {
                $slug = dirname($plugin_file);
                if ($slug === '.') {
                    $slug = basename($plugin_file, '.php');
                }

                $version = $plugin_data['Version'];
                $plugin_checksums = $this->get_plugin_checksums($slug, $version);

                if (is_wp_error($plugin_checksums) || empty($plugin_checksums)) {
                    $files_to_scan[] = [
                        'type' => 'unverifiable_plugin',
                        'path' => '',
                        'rel_path' => $plugin_file,
                        'expected_hash' => '',
                        'plugin_slug' => $plugin_data['Name']
                    ];
                } else {
                    foreach ($plugin_checksums as $file => $hash) {
                        if (strtolower(basename($file)) === 'readme.txt') {
                            continue;
                        }

                        $files_to_scan[] = [
                            'type' => 'plugin',
                            'path' => $wp_plugins_dir . $slug . '/' . $file,
                            'rel_path' => $slug . '/' . $file,
                            'expected_hash' => $hash,
                            'plugin_slug' => $plugin_data['Name']
                        ];
                    }
                }
            }
        }

        // 3. Uploads directory (PHP files) - Always scanned for security

        $upload_dir_info = wp_upload_dir();
        $uploads_path = $upload_dir_info['basedir'];

        if (is_dir($uploads_path)) {
            try {
                $iterator = new RecursiveIteratorIterator(
                    new RecursiveDirectoryIterator($uploads_path, RecursiveDirectoryIterator::SKIP_DOTS),
                    RecursiveIteratorIterator::SELF_FIRST,
                    RecursiveIteratorIterator::CATCH_GET_CHILD
                );

                $dangerous_extensions = ['php', 'php5', 'phtml', 'phar'];
                $abs_path = wp_normalize_path(trailingslashit(ABSPATH));

                foreach ($iterator as $file) {
                    if ($file->isFile()) {
                        $ext = strtolower($file->getExtension());
                        if (in_array($ext, $dangerous_extensions, true)) {
                            $file_path_normalized = wp_normalize_path($file->getPathname());
                            $rel_path = str_replace($abs_path, '', $file_path_normalized);

                            if (strpos($rel_path, 'wp-content/uploads/advaipbl_quarantine') !== false) {
                                continue;
                            }

                            $is_excluded = false;
                            foreach ($excluded_paths as $ex) {
                                if (!empty($ex) && strpos($rel_path, $ex) !== false) {
                                    $is_excluded = true;
                                    break;
                                }
                            }
                            if ($is_excluded) {
                                continue;
                            }

                            $files_to_scan[] = [
                                'type' => 'upload_php',
                                'path' => $file->getPathname(),
                                'rel_path' => $rel_path,
                                'expected_hash' => '',
                                'plugin_slug' => 'Uploads'
                            ];
                        }
                    }
                }
            } catch (Exception $e) {
            }
        }

        $high_risk_files = [
            ABSPATH . 'wp-config.php',
            ABSPATH . 'index.php',
            ABSPATH . 'wp-settings.php',
            ABSPATH . 'wp-load.php',
        ];

        $themes_dir = WP_CONTENT_DIR . '/themes';
        if (is_dir($themes_dir)) {
            $themes = glob($themes_dir . '/*', GLOB_ONLYDIR);
            if (is_array($themes)) {
                foreach ($themes as $theme) {
                    $high_risk_files[] = $theme . '/functions.php';
                    $high_risk_files[] = $theme . '/index.php';
                }
            }
        }

        $abs_path = wp_normalize_path(trailingslashit(ABSPATH));
        foreach ($high_risk_files as $hr_file) {
            if (file_exists($hr_file) && is_readable($hr_file)) {
                $file_path_normalized = wp_normalize_path($hr_file);
                $rel_path = str_replace($abs_path, '', $file_path_normalized);

                $files_to_scan[] = [
                    'type' => 'high_risk',
                    'path' => $hr_file,
                    'rel_path' => ltrim($rel_path, '/\\'),
                    'expected_hash' => '',
                    'plugin_slug' => 'High Risk'
                ];
            }
        }

        $filtered_files = [];
        foreach ($files_to_scan as $file) {
            $r_path = $file['rel_path'] ?? '';
            if (strpos($r_path, 'wp-content/plugins/advanced-ip-blocker/') === 0 || strpos($r_path, 'advanced-ip-blocker/') === 0) {
                continue;
            }
            $filtered_files[] = $file;
        }
        $files_to_scan = $filtered_files;

        wp_send_json_success([
            'files' => $files_to_scan,
            'total' => count($files_to_scan),
            'warning' => $warning
        ]);
    }

    /**
     * AJAX endpoint to scan a chunk of files.
     */
    public function ajax_scan_chunk()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error(['message' => 'Unauthorized']);
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $files = isset($_POST['files']) ? wp_unslash($_POST['files']) : [];
        if (!is_array($files)) {
            wp_send_json_error(['message' => 'Invalid data format.']);
        }

        $results = [];

        $has_deep_scan = false;
        foreach ($files as $f) {
            if (isset($f['type']) && $f['type'] === 'deep_scan_file') {
                $has_deep_scan = true;
                break;
            }
        }

        $core_checksums = null;
        $plugin_checksum_cache = [];
        $whitelist = $this->get_whitelist();

        if ($has_deep_scan) {
            $core_checksums = $this->get_core_checksums();
            if (is_wp_error($core_checksums)) {
                $core_checksums = [];
            }

            if (!function_exists('get_plugins')) {
                require_once ABSPATH . 'wp-admin/includes/plugin.php';
            }
            $installed_plugins = get_plugins();
            foreach ($installed_plugins as $p_file => $p_data) {
                $p_slug = dirname($p_file);
                if ($p_slug === '.') {
                    $p_slug = basename($p_file, '.php');
                }
                $plugin_checksum_cache[$p_slug] = [
                    'version' => $p_data['Version'],
                    'checksums' => null
                ];
            }
        }

        foreach ($files as $file_data) {
            $type = sanitize_text_field($file_data['type']);

            if ($type === 'unverifiable_plugin') {
                $results[] = [
                    'status' => 'unverifiable',
                    'rel_path' => sanitize_text_field($file_data['rel_path']),
                    'name' => sanitize_text_field($file_data['plugin_slug'])
                ];
                continue;
            }

            $path = sanitize_text_field($file_data['path']);
            $expected_hash = sanitize_text_field($file_data['expected_hash']);

            if (!file_exists($path)) {
                $results[] = [
                    'status' => 'missing',
                    'rel_path' => sanitize_text_field($file_data['rel_path']),
                    'type' => $type
                ];
                continue;
            }

            if ($type === 'upload_php') {
                $rel_path = sanitize_text_field($file_data['rel_path']);
                $is_whitelisted = $this->is_whitelisted($rel_path, $whitelist);
                $malware_status = $is_whitelisted ? 'Whitelisted' : $this->scan_for_malware($path);
                $results[] = [
                    'status' => 'malware_scan',
                    'rel_path' => $rel_path,
                    'type' => $type,
                    'malware' => $malware_status
                ];
                continue;
            }

            if ($type === 'deep_scan_file') {
                $rel_path = sanitize_text_field($file_data['rel_path']);
                $is_safe = false;

                if (isset($core_checksums[$rel_path])) {
                    $official_hash = $core_checksums[$rel_path];
                    if (md5_file($path) === $official_hash) {
                        $is_safe = true;
                    }
                } elseif (strpos($rel_path, 'wp-content/plugins/') === 0) {
                    $parts = explode('/', $rel_path);
                    if (count($parts) >= 3) {
                        $p_slug = '';
                        $p_file_in_dir = '';

                        if (count($parts) === 3) {
                            $p_slug = basename($parts[2], '.php');
                            $p_file_in_dir = $parts[2];
                        } else {
                            $p_slug = $parts[2];
                            $p_file_in_dir = implode('/', array_slice($parts, 3));
                        }

                        if (isset($plugin_checksum_cache[$p_slug])) {
                            if ($plugin_checksum_cache[$p_slug]['checksums'] === null) {
                                $chk = $this->get_plugin_checksums($p_slug, $plugin_checksum_cache[$p_slug]['version']);
                                if (is_wp_error($chk)) {
                                    $chk = [];
                                }
                                $plugin_checksum_cache[$p_slug]['checksums'] = $chk;
                            }

                            $p_checksums = $plugin_checksum_cache[$p_slug]['checksums'];
                            if (isset($p_checksums[$p_file_in_dir])) {
                                $official_hash = $p_checksums[$p_file_in_dir];
                                if (md5_file($path) === $official_hash) {
                                    $is_safe = true;
                                }
                            }
                        }
                    }
                }

                if ($is_safe) {
                    $results[] = ['status' => 'clean'];
                    continue;
                }

                $is_whitelisted = $this->is_whitelisted($rel_path, $whitelist);
                $malware_status = $is_whitelisted ? 'Whitelisted' : $this->scan_for_malware($path);
                if ($malware_status === 'Clean') {
                    $results[] = ['status' => 'clean'];
                } else {
                    $results[] = [
                        'status' => 'deep_scan_file',
                        'rel_path' => $rel_path,
                        'type' => $type,
                        'malware' => $malware_status
                    ];
                }
                continue;
            }

            if ($type === 'high_risk') {
                $rel_path = sanitize_text_field($file_data['rel_path']);
                $is_whitelisted = $this->is_whitelisted($rel_path, $whitelist);
                $malware_status = $is_whitelisted ? 'Whitelisted' : $this->scan_for_malware($path);
                $results[] = [
                    'status' => 'high_risk_scan',
                    'rel_path' => $rel_path,
                    'type' => $type,
                    'malware' => $malware_status
                ];
                continue;
            }

            $actual_hash = md5_file($path);

            if ($actual_hash === $expected_hash) {
                $results[] = [
                    'status' => 'clean',
                    'rel_path' => sanitize_text_field($file_data['rel_path']),
                    'type' => $type
                ];
            } else {
                $rel_path = sanitize_text_field($file_data['rel_path']);
                $is_whitelisted = $this->is_whitelisted($rel_path, $whitelist);
                $malware_status = $is_whitelisted ? 'Whitelisted' : $this->scan_for_malware($path);
                $results[] = [
                    'status' => 'modified',
                    'rel_path' => $rel_path,
                    'type' => $type,
                    'malware' => $malware_status
                ];
            }
        }

        wp_send_json_success(['results' => $results]);
    }

    public function scan_for_malware($path)
    {
        if (!file_exists($path) || !is_readable($path)) {
            return 'Unreadable';
        }

        static $signatures = null;
        if ($signatures === null) {
            $split_type = get_option('advaipbl_fim_signatures_split');
            if ($split_type === '2') {
                $signatures['raw'] = $this->get_chunked_option('advaipbl_fim_signatures_raw');
                $signatures['regex'] = $this->get_chunked_option('advaipbl_fim_signatures_regex');
                $signatures['domains'] = $this->get_chunked_option('advaipbl_fim_signatures_domains');
                $signatures['md5'] = get_option('advaipbl_fim_signatures_md5', '');
                $signatures['sha256'] = get_option('advaipbl_fim_signatures_sha256', '');
            } elseif ($split_type === '1') {
                $signatures['raw'] = get_option('advaipbl_fim_signatures_raw', []);
                $signatures['regex'] = get_option('advaipbl_fim_signatures_regex', []);
                $signatures['domains'] = get_option('advaipbl_fim_signatures_domains', []);
                $signatures['md5'] = get_option('advaipbl_fim_signatures_md5', '');
                $signatures['sha256'] = get_option('advaipbl_fim_signatures_sha256', '');
            } else {
                $signatures = get_option('advaipbl_fim_signatures');
            }
        }

        if (empty($signatures) || (!isset($signatures['raw']) && !isset($signatures['regex']) && !isset($signatures['md5']))) {
            return 'Clean';
        }

        if (!isset($signatures['raw']) && !isset($signatures['regex']) && !isset($signatures['domains']) && !isset($signatures['md5']) && !isset($signatures['sha256'])) {
            $signatures = ['raw' => $signatures];
        }

        $opts = $this->plugin->options;
        $enable_raw = !isset($opts['fim_enable_raw']) || !empty($opts['fim_enable_raw']);
        $enable_regex = !empty($opts['fim_enable_regex']);
        $enable_domains = !isset($opts['fim_enable_domains']) || !empty($opts['fim_enable_domains']);
        $enable_md5 = !isset($opts['fim_enable_md5']) || !empty($opts['fim_enable_md5']);
        $enable_sha256 = !empty($opts['fim_enable_sha256']);

        static $md5_array = null;
        if ($md5_array === null && !empty($signatures['md5'])) {
            $md5_array = is_array($signatures['md5']) ? $signatures['md5'] : str_split($signatures['md5'], 8);
        }

        if ($enable_md5 && !empty($md5_array)) {
            $md5 = md5_file($path);
            $md5_prefix = substr($md5, 0, 8);
            if (in_array($md5, $md5_array) || in_array($md5_prefix, $md5_array)) {
                $status = 'Found: Known Malware (MD5 Match)';
                $q_res = $this->internal_quarantine_file($path, 'MD5 Hash Match', true);
                if (!is_wp_error($q_res)) {
                    $status = 'Auto-Quarantined: Known Malware (MD5 Match)';
                }
                return $status;
            }
        }

        static $sha256_array = null;
        if ($sha256_array === null && !empty($signatures['sha256'])) {
            $sha256_array = is_array($signatures['sha256']) ? $signatures['sha256'] : str_split($signatures['sha256'], 64);
        }

        if ($enable_sha256 && !empty($sha256_array)) {
            $sha256 = hash_file('sha256', $path);
            if (in_array($sha256, $sha256_array)) {
                $status = 'Found: Known Malware (SHA256 Match)';
                $q_res = $this->internal_quarantine_file($path, 'SHA256 Hash Match', true);
                if (!is_wp_error($q_res)) {
                    $status = 'Auto-Quarantined: Known Malware (SHA256 Match)';
                }
                return $status;
            }
        }

        $content = file_get_contents($path, false, null, 0, 1048576);
        if ($content === false) {
            return 'Unreadable';
        }

        $found = [];

        $decode_obfuscated = function ($chars) {
            if (is_string($chars) && ctype_xdigit($chars)) {
                return hex2bin($chars);
            }
            if (is_array($chars)) {
                $pattern = '';
                foreach ($chars as $c) {
                    $pattern .= chr($c);
                }

                return $pattern;
            }

            return (string) $chars;
        };

        if ($enable_raw && !empty($signatures['raw'])) {
            foreach ($signatures['raw'] as $name => $chars) {
                $pattern = $decode_obfuscated($chars);
                if (stripos($content, $pattern) !== false) {
                    $found[] = is_numeric($name) ? 'Raw Signature' : $name;
                }
            }
        }

        if ($enable_domains && !empty($signatures['domains'])) {
            foreach ($signatures['domains'] as $name => $chars) {
                $pattern = $decode_obfuscated($chars);
                if (stripos($content, $pattern) !== false) {
                    $found[] = is_numeric($name) ? 'Malicious Domain' : $name;
                }
            }
        }

        static $combined_regex_chunks = null;
        static $combined_regex_entries = null;

        if ($enable_regex && !empty($signatures['regex'])) {
            if ($combined_regex_chunks === null) {
                $combined_regex_chunks = [];
                $combined_regex_entries = [];
                $current_batch = [];
                $current_batch_entries = [];
                $current_len = 0;

                foreach ($signatures['regex'] as $sig_name => $chars) {
                    $pattern = $decode_obfuscated($chars);
                    $escaped = preg_replace('/(?<!\\\\)~/', '\\~', $pattern);
                    $label = is_numeric($sig_name) ? 'RegEx Match' : (string) $sig_name;
                    $single_regex = '~(?:' . $escaped . ')~is';

                    // Keep patterns with backreferences or large quantifiers standalone
                    if (preg_match('/(?<!\\\\)\\\\[1-9]|\{\d{3,}/', $escaped)) {
                        $combined_regex_chunks[] = $single_regex;
                        $combined_regex_entries[] = [['name' => $label, 'pattern' => $single_regex]];
                        continue;
                    }

                    $item = '(?:' . $escaped . ')';
                    $item_len = strlen($item);

                    if ($current_len + $item_len > 4000 && !empty($current_batch)) {
                        $candidate = '~' . implode('|', $current_batch) . '~is';
                        if (@preg_match($candidate, '') !== false) {
                            $combined_regex_chunks[] = $candidate;
                            $combined_regex_entries[] = $current_batch_entries;
                        } else {
                            foreach ($current_batch_entries as $entry) {
                                $combined_regex_chunks[] = $entry['pattern'];
                                $combined_regex_entries[] = [$entry];
                            }
                        }
                        $current_batch = [];
                        $current_batch_entries = [];
                        $current_len = 0;
                    }

                    $current_batch[] = $item;
                    $current_batch_entries[] = ['name' => $label, 'pattern' => $single_regex];
                    $current_len += $item_len;
                }

                if (!empty($current_batch)) {
                    $candidate = '~' . implode('|', $current_batch) . '~is';
                    if (@preg_match($candidate, '') !== false) {
                        $combined_regex_chunks[] = $candidate;
                        $combined_regex_entries[] = $current_batch_entries;
                    } else {
                        foreach ($current_batch_entries as $entry) {
                            $combined_regex_chunks[] = $entry['pattern'];
                            $combined_regex_entries[] = [$entry];
                        }
                    }
                }
            }

            foreach ($combined_regex_chunks as $chunk_idx => $regex_chunk) {
                if (@preg_match($regex_chunk, $content)) {
                    $matched_label = 'RegEx Match';
                    if (!empty($combined_regex_entries[$chunk_idx])) {
                        foreach ($combined_regex_entries[$chunk_idx] as $entry) {
                            if (@preg_match($entry['pattern'], $content)) {
                                $matched_label = $entry['name'];
                                break;
                            }
                        }
                    }
                    $found[] = $matched_label;
                    break;
                }
            }
        }

        if (empty($found)) {
            return 'Clean';
        }

        $basename = basename($path);
        $is_core_or_theme_file = in_array($basename, ['wp-config.php', 'wp-settings.php', 'wp-load.php', 'index.php', 'functions.php', 'wp-blog-header.php']);
        if ($is_core_or_theme_file) {
            $found = array_filter($found, function($item) {
                return strpos($item, 'AMW_Raw_') === false && $item !== 'Raw Signature';
            });
        }

        if (empty($found)) {
            return 'Clean';
        }

        return 'Found: ' . implode(', ', array_unique($found));
    }

    /**
     * Get Core Checksums from API.
     */
    public function get_core_checksums()
    {
        global $wp_version, $wp_local_package;

        $locale = get_locale();
        if (isset($wp_local_package)) {
            $locale = $wp_local_package;
        }

        $transient_key = 'advaipbl_core_checksums_' . $wp_version . '_' . $locale;
        $cached = get_transient($transient_key);
        if ($cached) {
            return $cached;
        }

        $url = add_query_arg([
            'version' => $wp_version,
            'locale'  => $locale
        ], 'https://api.wordpress.org/core/checksums/1.0/');

        $response = wp_remote_get($url, ['timeout' => 15]);

        if (is_wp_error($response)) {
            if ($locale !== 'en_US') {
                $url = add_query_arg(['version' => $wp_version, 'locale' => 'en_US'], 'https://api.wordpress.org/core/checksums/1.0/');
                $response = wp_remote_get($url, ['timeout' => 15]);
            }
            if (is_wp_error($response)) {
                return $response;
            }
        }

        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);

        if (isset($data['checksums']) && is_array($data['checksums'])) {
            set_transient($transient_key, $data['checksums'], 12 * HOUR_IN_SECONDS);

            return $data['checksums'];
        }

        return new WP_Error('api_error', 'Invalid response from WP API.');
    }

    /**
     * Get Plugin Checksums from API.
     */
    private function get_plugin_checksums($slug, $version)
    {
        $transient_key = 'advaipbl_plug_chk_' . md5($slug . $version);
        $cached = get_transient($transient_key);
        if ($cached) {
            return $cached;
        }

        $url = "https://downloads.wordpress.org/plugin-checksums/{$slug}/{$version}.json";
        $response = wp_remote_get($url, ['timeout' => 10]);

        if (is_wp_error($response)) {
            return $response;
        }

        $code = wp_remote_retrieve_response_code($response);
        if ($code !== 200) {
            return new WP_Error('not_found', 'Plugin not found on WP.org');
        }

        $body = wp_remote_retrieve_body($response);
        $data = json_decode($body, true);

        if (isset($data['files']) && is_array($data['files'])) {
            $checksums = [];
            foreach ($data['files'] as $file => $info) {
                if (isset($info['md5'])) {
                    $checksums[$file] = $info['md5'];
                }
            }
            set_transient($transient_key, $checksums, 12 * HOUR_IN_SECONDS);

            return $checksums;
        }

        return new WP_Error('api_error', 'Invalid format');
    }

    /**
     * AJAX endpoint to log frontend FIM errors into the general audit log.
     */
    public function ajax_log_error()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error(['message' => 'Unauthorized']);
        }

        $error_msg = isset($_POST['error_msg']) ? sanitize_text_field(wp_unslash($_POST['error_msg'])) : 'Unknown FIM Error';

        $this->plugin->log_event('FIM Error', $error_msg, 'High');

        wp_send_json_success();
    }

    /**
     * AJAX endpoint to fetch core and plugin update recommendations.
     */
    public function ajax_get_updates()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error('Unauthorized');
        }

        $data = $this->get_environment_summary();
        wp_send_json_success($data);
    }

    public function ajax_save_history()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error('Unauthorized');
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $history_data = isset($_POST['history_data']) ? json_decode(wp_unslash($_POST['history_data']), true) : null;
        if (!$history_data) {
            wp_send_json_error('Invalid data');
        }

        $history = get_option('advaipbl_fim_history', []);
        if (!is_array($history)) {
            $history = [];
        }

        $history_data['timestamp'] = time();

        array_unshift($history, $history_data);

        $history = array_slice($history, 0, 10);

        update_option('advaipbl_fim_history', $history);

        wp_send_json_success('History saved');
    }

    public function ajax_get_history()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error('Unauthorized');
        }

        $history = get_option('advaipbl_fim_history', []);
        wp_send_json_success($history);
    }

    private function get_environment_summary()
    {
        global $wp_version;
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $summary = [
            'core' => [
                'version' => $wp_version,
                'update_available' => false,
                'new_version' => ''
            ],
            'plugins' => []
        ];

        $core = get_site_transient('update_core');
        if (!empty($core) && is_object($core) && isset($core->updates) && is_array($core->updates)) {
            foreach ($core->updates as $update) {
                if ($update->response === 'upgrade') {
                    $summary['core']['update_available'] = true;
                    $summary['core']['new_version'] = $update->current;
                    break;
                }
            }
        }

        $all_plugins = get_plugins();
        $plugin_updates = get_site_transient('update_plugins');

        foreach ($all_plugins as $file => $plugin_data) {
            $slug = dirname($file);
            if ($slug === '.') {
                $slug = basename($file, '.php');
            }

            $has_update = false;
            $new_version = '';

            if (!empty($plugin_updates) && is_object($plugin_updates) && isset($plugin_updates->response[$file])) {
                $has_update = true;
                $new_version = $plugin_updates->response[$file]->new_version;
            }

            $summary['plugins'][] = [
                'file' => $file,
                'slug' => $slug,
                'name' => $plugin_data['Name'],
                'version' => $plugin_data['Version'],
                'update_available' => $has_update,
                'new_version' => $new_version
            ];
        }

        wp_send_json_success($summary);
    }

    public function set_html_mail_content_type()
    {
        return 'text/html';
    }

    public function ajax_email_report()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error('Unauthorized');
        }

        if (empty($_POST['history_data'])) {
            wp_send_json_error('No data provided');
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
        $data_json = wp_unslash($_POST['history_data']);
        $data = json_decode($data_json, true);

        if (!$data) {
            wp_send_json_error('Invalid JSON data');
        }

        $email = '';
        if (isset($this->plugin->options['notification_email']) && !empty($this->plugin->options['notification_email'])) {
            $email = $this->plugin->options['notification_email'];
        } else {
            $email = get_option('admin_email');
        }

        if (!is_email($email)) {
            wp_send_json_error('No valid email configured.');
        }

        $site_name = get_bloginfo('name');

        /* translators: %s is a placeholder */
        $subject = sprintf(__('[%s] File Integrity Monitor Report', 'advanced-ip-blocker'), $site_name);

        $date_str = isset($data['timestamp']) ? gmdate('Y-m-d H:i:s', $data['timestamp']) : gmdate('Y-m-d H:i:s');
        if (isset($data['timings']['start'])) {
            $date_str = gmdate('Y-m-d H:i:s', (int)($data['timings']['start'] / 1000));
        }

        $html = '<div style="font-family: sans-serif; max-width: 600px; margin: 0 auto; color: #333; border: 1px solid #ddd; padding: 20px;">';
        $html .= '<h2 style="background: #007cba; color: #fff; padding: 15px; margin: -20px -20px 20px -20px;">' . __('File Integrity Scan Report', 'advanced-ip-blocker') . '</h2>';
        $html .= '<p><strong>' . __('Site:', 'advanced-ip-blocker') . '</strong> ' . esc_html($site_name) . '</p>';
        $html .= '<p><strong>' . __('Date:', 'advanced-ip-blocker') . '</strong> ' . esc_html($date_str) . ' (UTC)</p>';

        $type_labels = [
            'all' => __('Core + Plugins', 'advanced-ip-blocker'),
            'core' => __('WordPress Core Only', 'advanced-ip-blocker'),
            'plugins' => __('Plugins Only', 'advanced-ip-blocker'),
            'deep_scan' => __('Deep Scan (All PHP Files)', 'advanced-ip-blocker')
        ];
        $s_type = isset($data['scan_type']) ? $data['scan_type'] : 'all';
        $type_str = isset($type_labels[$s_type]) ? $type_labels[$s_type] : $s_type;
        $html .= '<p><strong>' . __('Scan Type:', 'advanced-ip-blocker') . '</strong> ' . esc_html($type_str) . '</p>';

        if (isset($data['timings'])) {
            $dur = intval($data['timings']['duration_sec']);
            $m = floor($dur / 60);
            $s = $dur % 60;
            $dur_str = $m > 0 ? "{$m}m {$s}s" : "{$s}s";
            $html .= '<p><strong>' . __('Duration:', 'advanced-ip-blocker') . '</strong> ' . esc_html($dur_str) . '</p>';
        }

        $html .= '<hr style="border: 0; border-top: 1px solid #eee; margin: 20px 0;" />';

        $has_threats = false;

        $build_table = function ($title, $color, $icon, $items) {
            $html = '<h3 style="color: ' . $color . '; margin-top: 25px;">' . $icon . ' ' . $title . ' (' . count($items) . ')</h3>';
            $html .= '<table style="width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; text-align: left;">';
            $html .= '<thead><tr style="background-color: ' . $color . '; color: #fff;">';
            $html .= '<th style="padding: 8px; border: 1px solid #ddd;">' . __('File Path', 'advanced-ip-blocker') . '</th>';
            $html .= '<th style="padding: 8px; border: 1px solid #ddd;">' . __('Type', 'advanced-ip-blocker') . '</th>';
            $html .= '<th style="padding: 8px; border: 1px solid #ddd;">' . __('Status', 'advanced-ip-blocker') . '</th>';
            $html .= '<th style="padding: 8px; border: 1px solid #ddd;">' . __('Malware Scan', 'advanced-ip-blocker') . '</th>';
            $html .= '</tr></thead><tbody>';

            foreach ($items as $file) {
                $path = is_array($file) ? ($file['rel_path'] ?? '') : $file;

                $type_val = is_array($file) && isset($file['type']) ? $file['type'] : 'unknown';
                $type_label = $type_val === 'core' ? 'WordPress Core' : ($type_val === 'plugin' ? 'Plugin' : 'Other');

                $status = __('Unknown', 'advanced-ip-blocker');
                if (is_array($file) && isset($file['status'])) {
                    if ($file['status'] === 'high_risk_scan') {
                        $status = __('High Risk File', 'advanced-ip-blocker');
                    } elseif ($file['status'] === 'uploads_scan') {
                        $status = __('Suspicious Upload', 'advanced-ip-blocker');
                    } elseif ($file['status'] === 'missing') {
                        $status = __('Missing File', 'advanced-ip-blocker');
                    } elseif ($file['status'] === 'modified') {
                        $status = __('Hash Mismatch', 'advanced-ip-blocker');
                    } elseif ($file['status'] === 'unrecognized') {
                        $status = __('Unrecognized File', 'advanced-ip-blocker');
                    }
                }

                $malware_text = is_array($file) && !empty($file['malware']) ? $file['malware'] : 'Clean';
                if ($malware_text === 'Clean') {
                    $malware_html = '<span style="color: #00a32a; font-weight: bold;">&#x2705; Clean</span>';
                } else {
                    $malware_html = '<span style="color: #d63638; font-weight: bold;">&#x1F6A8; ' . esc_html($malware_text) . '</span>';
                }

                $html .= '<tr style="background-color: #fcfcfc;">';
                $html .= '<td style="padding: 8px; border: 1px solid #ddd; word-break: break-all;"><code>' . esc_html($path) . '</code></td>';
                $html .= '<td style="padding: 8px; border: 1px solid #ddd;">' . esc_html($type_label) . '</td>';
                $html .= '<td style="padding: 8px; border: 1px solid #ddd;">' . esc_html($status) . '</td>';
                $html .= '<td style="padding: 8px; border: 1px solid #ddd;">' . $malware_html . '</td>';
                $html .= '</tr>';
            }
            $html .= '</tbody></table>';

            return $html;
        };

        if (!empty($data['high_risk'])) {
            $has_threats = true;
            $html .= $build_table(__('High-Risk Files Detected', 'advanced-ip-blocker'), '#d63638', '&#x1F6A8;', $data['high_risk']);
        }

        if (!empty($data['modified'])) {
            $has_threats = true;
            $html .= $build_table(__('Modified Files', 'advanced-ip-blocker'), '#d63638', '&#x26A0;&#xFE0F;', $data['modified']);
        }

        if (!empty($data['uploads'])) {
            $has_threats = true;
            $html .= $build_table(__('Suspicious Uploads', 'advanced-ip-blocker'), '#d63638', '&#x26A0;&#xFE0F;', $data['uploads']);
        }

        if (!empty($data['deep_scan'])) {
            $has_threats = true;
            $html .= $build_table(__('Deep Scan Malware Detected', 'advanced-ip-blocker'), '#d63638', '&#x1F6A8;', $data['deep_scan']);
        }

        if (!$has_threats) {
            $html .= '<div style="background: #edfaef; border-left: 4px solid #00a32a; padding: 15px;">';
            $html .= '<h3 style="color: #00a32a; margin-top: 0;">&#x2705; ' . __('No Threats Detected', 'advanced-ip-blocker') . '</h3>';
            $html .= '<p style="margin-bottom: 0;">' . __('All scanned files appear to be clean and match their expected repository hashes.', 'advanced-ip-blocker') . '</p>';
            $html .= '</div>';
        }

        if (!empty($data['env'])) {
            $html .= '<h3 style="color: #333; margin-top: 30px;">&#x1F4CB; ' . __('Environment Summary', 'advanced-ip-blocker') . '</h3>';
            $html .= '<ul style="background: #f9f9f9; padding: 15px 15px 15px 35px; border-left: 4px solid #007cba;">';
            if (!empty($data['env']['core'])) {
                $core = $data['env']['core'];
                $status = !empty($core['update_available']) ? '<span style="color:#d63638;">' . __('Update available', 'advanced-ip-blocker') . '</span>' : '<span style="color:#00a32a;">' . __('Up to date', 'advanced-ip-blocker') . '</span>';
                $html .= '<li><strong>WordPress Core</strong> (v' . esc_html($core['version']) . ') - ' . $status . '</li>';
            }
            if (!empty($data['env']['plugins'])) {
                $outdated_plugins = 0;
                foreach ($data['env']['plugins'] as $plugin) {
                    if (!empty($plugin['update_available'])) {
                        $outdated_plugins++;
                    }
                }
                $html .= '<li><strong>' . __('Total Plugins:', 'advanced-ip-blocker') . '</strong> ' . count($data['env']['plugins']) . ' (' . $outdated_plugins . ' ' . __('updates available', 'advanced-ip-blocker') . ')</li>';
            }
            $html .= '</ul>';
        }

        if (!empty($data['unverifiable'])) {
            $html .= '<h3 style="color: #82878c; margin-top: 30px;">&#x1F6E1;&#xFE0F; ' . __('Unverifiable / Premium Plugins', 'advanced-ip-blocker') . '</h3>';
            $html .= '<ul style="background: #f0f0f1; padding: 15px 15px 15px 35px; border-left: 4px solid #82878c;">';
            foreach ($data['unverifiable'] as $plugin) {
                $html .= '<li>' . esc_html($plugin) . '</li>';
            }
            $html .= '</ul>';
        }

        $clean_count = isset($data['clean']) ? intval($data['clean']) : 0;
        $html .= '<p style="margin-top: 20px;"><strong>' . __('Clean Files Scanned:', 'advanced-ip-blocker') . '</strong> ' . $clean_count . '</p>';

        $dashboard_url = admin_url('admin.php?page=advaipbl_settings_page&tab=integrity&sub-tab=fim_dashboard');
        $settings_url = admin_url('admin.php?page=advaipbl_settings_page&tab=settings&sub-tab=general_settings#section-notifications');
        $plugin_version = defined('ADVAIPBL_VERSION') ? ADVAIPBL_VERSION : '8.14.3';

        $html .= '<div style="margin-top: 40px; padding-top: 20px; border-top: 1px solid #eee; font-size: 12px; color: #777; text-align: center; line-height: 1.6;">';
        $html .= '<p style="margin: 0;">' . __('This email was generated by the Advanced IP Blocker plugin.', 'advanced-ip-blocker') . '</p>';

        /* translators: %s is a placeholder */
        $html .= '<p style="margin: 5px 0;">' . sprintf(__('View scan results and history in the <a href="%s" style="color: #007cba; text-decoration: none;">Integrity Scanner Dashboard</a>.', 'advanced-ip-blocker'), esc_url($dashboard_url)) . '</p>';

        /* translators: %s is a placeholder */
        $html .= '<p style="margin: 5px 0;">' . sprintf(__('To unsubscribe from these updates, please visit the <a href="%s" style="color: #007cba; text-decoration: none;">settings page</a>.', 'advanced-ip-blocker'), esc_url($settings_url)) . '</p>';

        /* translators: %s is a placeholder */
        $html .= '<p style="margin: 15px 0 0 0; color: #999;">' . sprintf(__('Sent by Advanced IP Blocker v%s', 'advanced-ip-blocker'), esc_html($plugin_version)) . '</p>';
        $html .= '</div>';

        $html .= '</div>';

        add_filter('wp_mail_content_type', [$this, 'set_html_mail_content_type']);
        $sent = wp_mail($email, $subject, $html);
        remove_filter('wp_mail_content_type', [$this, 'set_html_mail_content_type']);

        if ($sent) {
            wp_send_json_success();
        } else {
            wp_send_json_error('Failed to send email. Check your WordPress mail configuration.');
        }
    }

    /**
     * Get the current FIM whitelist.
     */
    private function get_whitelist()
    {
        return get_option('advaipbl_fim_whitelist', []);
    }

    private function is_whitelisted($rel_path, $whitelist)
    {
        if (in_array($rel_path, $whitelist)) {
            return true;
        }

        // Auto-ignore our own plugin to prevent false positives from security-related keywords
        if (strpos($rel_path, 'wp-content/plugins/advanced-ip-blocker/') === 0 || strpos($rel_path, 'advanced-ip-blocker/') === 0) {
            return true;
        }

        if (strpos($rel_path, 'wp-content/plugins/') === 0) {
            $standard_plugin_path = substr($rel_path, strlen('wp-content/plugins/'));
            if (in_array($standard_plugin_path, $whitelist)) {
                return true;
            }
        } else {
            $deep_scan_path = 'wp-content/plugins/' . $rel_path;
            if (in_array($deep_scan_path, $whitelist)) {
                return true;
            }
        }

        if (strpos($rel_path, 'wp-content/themes/') === 0) {
            $standard_theme_path = substr($rel_path, strlen('wp-content/themes/'));
            if (in_array($standard_theme_path, $whitelist)) {
                return true;
            }
        } else {
            $deep_scan_theme_path = 'wp-content/themes/' . $rel_path;
            if (in_array($deep_scan_theme_path, $whitelist)) {
                return true;
            }
        }

        return false;
    }

    /**
     * AJAX endpoint to add a file to the whitelist.
     */
    /**
     * AJAX endpoint to gather the list of whitelisted files.
     */
    public function ajax_get_whitelist_list()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error(['message' => 'Unauthorized']);
        }
        $whitelist = $this->get_whitelist();
        wp_send_json_success($whitelist);
    }

    public function ajax_add_whitelist()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error(['message' => 'Unauthorized']);
        }

        $rel_path = isset($_POST['rel_path']) ? sanitize_text_field(wp_unslash($_POST['rel_path'])) : '';
        if (empty($rel_path)) {
            wp_send_json_error(['message' => 'Invalid path']);
        }

        $whitelist = $this->get_whitelist();
        if (!in_array($rel_path, $whitelist)) {
            $whitelist[] = $rel_path;
            update_option('advaipbl_fim_whitelist', $whitelist);
        }

        wp_send_json_success(['message' => __('File marked as safe.', 'advanced-ip-blocker')]);
    }

    /**
     * AJAX endpoint to remove a file from the whitelist.
     */
    public function ajax_remove_whitelist()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error(['message' => 'Unauthorized']);
        }

        $rel_path = isset($_POST['rel_path']) ? sanitize_text_field(wp_unslash($_POST['rel_path'])) : '';
        if (empty($rel_path)) {
            wp_send_json_error(['message' => 'Invalid path']);
        }

        $whitelist = $this->get_whitelist();
        if (($key = array_search($rel_path, $whitelist)) !== false) {
            unset($whitelist[$key]);
            update_option('advaipbl_fim_whitelist', array_values($whitelist));
        }

        wp_send_json_success(['message' => __('File removed from whitelist.', 'advanced-ip-blocker')]);
    }

    private function get_quarantine_dir()
    {
        $upload_dir = wp_upload_dir();
        $q_dir = trailingslashit($upload_dir['basedir']) . 'advaipbl_quarantine';
        if (!is_dir($q_dir)) {
            wp_mkdir_p($q_dir);
        }

        // Security: Deny all HTTP access
        $htaccess = trailingslashit($q_dir) . '.htaccess';
        if (!file_exists($htaccess)) {
            file_put_contents($htaccess, "Order Allow,Deny
Deny from all
<Files *>
    Deny from all
</Files>");
        }

        // Security: Empty index
        $index = trailingslashit($q_dir) . 'index.php';
        if (!file_exists($index)) {
            file_put_contents($index, "<?php
// Silence is golden.");
        }

        return $q_dir;
    }

    public function internal_quarantine_file($full_path, $malware_type, $is_auto = false)
    {
        $abs_path = wp_normalize_path(trailingslashit(ABSPATH));
        $file_path = str_replace($abs_path, '', wp_normalize_path($full_path));

        if (!file_exists($full_path)) {
            return new WP_Error('not_found', 'File not found on server.');
        }

        if (strpos($file_path, 'wp-admin/') === 0 || strpos($file_path, 'wp-includes/') === 0 || dirname($file_path) === '.') {
            return new WP_Error('core_file', 'Cannot quarantine WordPress core files.');
        }

        $active_theme_dir = wp_normalize_path(get_stylesheet_directory());
        $parent_theme_dir = wp_normalize_path(get_template_directory());
        if (strpos($full_path, $active_theme_dir) === 0 || strpos($full_path, $parent_theme_dir) === 0) {
            return new WP_Error('theme_file', 'Cannot quarantine active theme files.');
        }

        if (strpos($file_path, 'wp-content/plugins/') === 0) {
            if (!$is_auto) {
                return new WP_Error('plugin_file', 'Cannot quarantine plugin files to prevent site breakage. Please disable the plugin and remove manually.');
            }
        }

        $q_dir = $this->get_quarantine_dir();
        $vault_filename = md5(time() . $file_path . wp_rand()) . '.quarantined';
        $vault_path = trailingslashit($q_dir) . $vault_filename;

        if (@rename($full_path, $vault_path)) { // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected
            global $wpdb;
            $table = $wpdb->prefix . 'advaipbl_quarantine';
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
            $wpdb->insert(
                $table,
                [
                    'original_path' => $file_path,
                    'vault_filename' => $vault_filename,
                    'malware_type' => $malware_type,
                    'timestamp' => current_time('mysql', true)
                ],
                ['%s', '%s', '%s', '%s']
            );

            if ($is_auto && isset($this->plugin->notification_manager)) {
                $this->plugin->notification_manager->send_auto_quarantine_notification($file_path, $malware_type);
            }

            return true;
        }

        return new WP_Error('move_failed', 'Failed to move file to quarantine vault.');
    }

    public function ajax_quarantine_file()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error('Unauthorized');
        }

        $file_path = isset($_POST['file_path']) ? sanitize_text_field(wp_unslash($_POST['file_path'])) : '';
        $malware_type = isset($_POST['malware_type']) ? sanitize_text_field(wp_unslash($_POST['malware_type'])) : 'unknown';

        if (empty($file_path)) {
            wp_send_json_error('No file provided.');
        }

        // Anti Path-Traversal Check
        if (validate_file($file_path) !== 0) {
            wp_send_json_error('Path traversal detected. File must be strictly within the WordPress directory.');
        }

        $abs_path = wp_normalize_path(trailingslashit(ABSPATH));
        $full_path = wp_normalize_path($abs_path . $file_path);

        $result = $this->internal_quarantine_file($full_path, $malware_type, false);

        if (is_wp_error($result)) {
            wp_send_json_error($result->get_error_message());
        }

        wp_send_json_success('File quarantined successfully.');
    }

    public function ajax_restore_quarantine()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error('Unauthorized');
        }

        $id = isset($_POST['id']) ? intval($_POST['id']) : 0;
        if (!$id) {
            wp_send_json_error('Invalid ID.');
        }

        global $wpdb;
        $table = $wpdb->prefix . 'advaipbl_quarantine';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $record = $wpdb->get_row($wpdb->prepare("SELECT * FROM $table WHERE id = %d", $id));

        if (!$record) {
            wp_send_json_error('Record not found.');
        }

        $q_dir = $this->get_quarantine_dir();
        $vault_path = trailingslashit($q_dir) . $record->vault_filename;
        $abs_path = wp_normalize_path(trailingslashit(ABSPATH));
        $original_full_path = wp_normalize_path($abs_path . $record->original_path);

        if (!file_exists($vault_path)) {
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $wpdb->delete($table, ['id' => $id], ['%d']);
            wp_send_json_error('Quarantined file missing from vault. Record deleted.');
        }

        $dest_dir = dirname($original_full_path);
        if (!is_dir($dest_dir)) {
            wp_mkdir_p($dest_dir);
        }

        if (rename($vault_path, ABSPATH . ltrim($record->original_path, '/'))) { // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $wpdb->delete($table, ['id' => $id], ['%d']);
            wp_send_json_success('File restored successfully.');
        } else {
            wp_send_json_error('Failed to restore file.');
        }
    }

    public function ajax_delete_quarantine()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error('Unauthorized');
        }

        $id = isset($_POST['id']) ? intval($_POST['id']) : 0;
        if (!$id) {
            wp_send_json_error('Invalid ID.');
        }

        global $wpdb;
        $table = $wpdb->prefix . 'advaipbl_quarantine';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $record = $wpdb->get_row($wpdb->prepare("SELECT * FROM $table WHERE id = %d", $id));

        if ($record) {
            $q_dir = $this->get_quarantine_dir();
            $vault_path = trailingslashit($q_dir) . $record->vault_filename;
            if (file_exists($vault_path)) {
                wp_delete_file($vault_path);
            }
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
            $wpdb->delete($table, ['id' => $id], ['%d']);
        }

        wp_send_json_success('File permanently deleted.');
    }

    public function ajax_get_quarantine_list()
    {
        check_ajax_referer('advaipbl_admin_ajax_nonce', 'nonce');
        if (!current_user_can('advaipbl_manage_settings')) {
            wp_send_json_error('Unauthorized');
        }

        global $wpdb;
        $table = $wpdb->prefix . 'advaipbl_quarantine';
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $results = $wpdb->get_results("SELECT * FROM $table ORDER BY timestamp DESC", ARRAY_A);

        if (!is_array($results)) {
            $results = [];
        }

        foreach ($results as &$row) {
            $row['timestamp'] = get_date_from_gmt($row['timestamp'], 'Y-m-d H:i:s');
        }

        wp_send_json_success($results);
    }

    private function get_chunked_option($option_name) {
        $count = get_option($option_name . '_chunks', false);
        if ($count === false) {
            return get_option($option_name, []);
        }
        $result = [];
        for ($i = 0; $i < $count; $i++) {
            $chunk = get_option($option_name . '_' . $i, []);
            if (is_array($chunk)) {
                foreach ($chunk as $k => $v) {
                    $result[$k] = $v;
                }
            }
        }
        return $result;
    }
}
