<?php
// Auth routes / flow
// Comments: English only per user's instruction
if (!defined('ABSPATH')) { exit; }

class LPG_Auth {

    public function __construct() {
        add_action('rest_api_init', function() {
            register_rest_route('lp-google/v1', '/start', [
                'methods' => 'GET',
                'callback' => [$this, 'start'],
                'permission_callback' => '__return_true',
            ]);
            register_rest_route('lp-google/v1', '/callback', [
                'methods' => 'GET',
                'callback' => [$this, 'callback'],
                'permission_callback' => '__return_true',
            ]);
        });
    }

    public static function start_url() {
        return rest_url('lp-google/v1/start');
    }

    public function start($request) {
        $settings = LPG_Helpers::get_settings();
        $client_id = trim($settings['client_id']);
        $client_secret = trim($settings['client_secret']);
        $redirect_uri = trim($settings['redirect_uri']);
        if (empty($redirect_uri)) {
            $redirect_uri = home_url('/wp-json/lp-google/v1/callback');
        }

        if (empty($client_id)) {
            return new WP_REST_Response(['error' => 'Missing client_id in settings'], 400);
        }

        // Generate PKCE + state + nonce and persist in transient
        $state = LPG_Helpers::random_urlsafe(16);
        $nonce = LPG_Helpers::random_urlsafe(16);
        $code_verifier = LPG_Helpers::random_urlsafe(64);
        $code_challenge = LPG_Helpers::code_challenge_from_verifier($code_verifier);

        LPG_Helpers::set_session_data([
            'state' => $state,
            'nonce' => $nonce,
            'code_verifier' => $code_verifier,
            'redirect_to' => isset($_GET['redirect_to']) ? esc_url_raw($_GET['redirect_to']) : '',
            'time' => time(),
        ]);

        $auth_url = LPG_Helpers::build_auth_url($state, $nonce, $code_challenge, $redirect_uri, $client_id);
        return LPG_Helpers::redirect($auth_url);
    }

    public function callback($request) {
        $settings = LPG_Helpers::get_settings();
        $client_id = trim($settings['client_id']);
        $client_secret = trim($settings['client_secret']);
        $redirect_uri = trim($settings['redirect_uri']);
        if (empty($redirect_uri)) {
            $redirect_uri = home_url('/wp-json/lp-google/v1/callback');
        }

        $sess = LPG_Helpers::get_session_data();
        if (!$sess) {
            return new WP_REST_Response(['error' => 'Session expired or not found'], 400);
        }

        $state = sanitize_text_field($_GET['state'] ?? '');
        $code = sanitize_text_field($_GET['code'] ?? '');
        $error = sanitize_text_field($_GET['error'] ?? '');
        if (!empty($error)) {
            LPG_Helpers::clear_session_data();
            return new WP_REST_Response(['error' => $error], 400);
        }
        if (empty($state) || $state !== $sess['state']) {
            LPG_Helpers::clear_session_data();
            return new WP_REST_Response(['error' => 'Invalid state'], 400);
        }

        // Exchange code for tokens
        $token_resp = LPG_Helpers::exchange_code_for_tokens($code, $redirect_uri, $client_id, $client_secret, $sess['code_verifier']);
        if (is_wp_error($token_resp)) {
            LPG_Helpers::clear_session_data();
            return new WP_REST_Response(['error' => $token_resp->get_error_message(), 'details'=>$token_resp->get_error_data()], 400);
        }

        $id_token = $token_resp['id_token'] ?? '';
        if (empty($id_token)) {
            LPG_Helpers::clear_session_data();
            return new WP_REST_Response(['error' => 'Missing id_token'], 400);
        }

        // Verify id_token using Google tokeninfo
        $claims = LPG_Helpers::verify_id_token($id_token, $client_id, $sess['nonce']);
        if (is_wp_error($claims)) {
            LPG_Helpers::clear_session_data();
            return new WP_REST_Response(['error' => $claims->get_error_message(), 'details'=>$claims->get_error_data()], 400);
        }

        // Optional: domain restriction
        $allowed_domains = array_filter(array_map('trim', explode(',', $settings['allowed_domains'])));
        if (!empty($allowed_domains) && !empty($claims['email'])) {
            $parts = explode('@', $claims['email']);
            $domain = end($parts);
            if (!in_array(strtolower($domain), array_map('strtolower', $allowed_domains), true)) {
                LPG_Helpers::clear_session_data();
                return new WP_REST_Response(['error' => 'Email domain not allowed'], 403);
            }
        }

        // Map or create WP user
        $email = sanitize_email($claims['email'] ?? '');
        $email_verified = !empty($claims['email_verified']) && ($claims['email_verified'] === true || $claims['email_verified'] === 'true');
        $sub = sanitize_text_field($claims['sub'] ?? '');
        $name = sanitize_text_field($claims['name'] ?? '');
        $picture = esc_url_raw($claims['picture'] ?? '');

        if (empty($sub)) {
            LPG_Helpers::clear_session_data();
            return new WP_REST_Response(['error' => 'Missing subject'], 400);
        }

        // Try by google_sub first
        $user = self::get_user_by_google_sub($sub);

        if (!$user && $email) {
            // Auto-link by email if enabled
            if ($settings['auto_link_email'] === 'yes') {
                $user = get_user_by('email', $email);
            }
        }

        if (!$user) {
            // Create new user
            if (!$email || !$email_verified) {
                // Require a verified email for account creation
                LPG_Helpers::clear_session_data();
                return new WP_REST_Response(['error' => 'Email is missing or not verified'], 400);
            }
            $username = self::generate_username_from_email($email);
            $random_password = wp_generate_password(24, true, true);
            $user_id = wp_create_user($username, $random_password, $email);
            if (is_wp_error($user_id)) {
                LPG_Helpers::clear_session_data();
                return new WP_REST_Response(['error' => 'Failed to create user', 'details' => $user_id->get_error_message()], 500);
            }
            $user = get_user_by('id', $user_id);
            // Assign default role
            $role = $settings['default_role'] ?: 'subscriber';
            $user->set_role($role);
        }

        // Persist google_sub mapping + profile
        if ($user) {
            update_user_meta($user->ID, '_google_sub', $sub);
            if ($name) wp_update_user(['ID'=>$user->ID, 'display_name'=>$name]);
            if ($picture) update_user_meta($user->ID, '_google_picture', $picture);
        }

        // Sign in
        wp_set_current_user($user->ID);
        wp_set_auth_cookie($user->ID, true);
        do_action('wp_login', $user->user_login, $user);

        // Redirect
        $redirect_to = $sess['redirect_to'] ?: LPG_Helpers::post_login_redirect_url();
        LPG_Helpers::clear_session_data();
        return LPG_Helpers::redirect($redirect_to);
    }

    public static function get_user_by_google_sub($sub) {
        $users = get_users([
            'meta_key' => '_google_sub',
            'meta_value' => $sub,
            'number' => 1,
            'count_total' => false,
            'fields' => 'all',
        ]);
        if (!empty($users)) return $users[0];
        return false;
    }

    public static function generate_username_from_email($email) {
        $base = sanitize_user(current(explode('@', $email)), true);
        if (!$base) $base = 'user';
        $candidate = $base;
        $i = 1;
        while (username_exists($candidate)) {
            $candidate = $base . $i;
            $i++;
        }
        return $candidate;
    }
}
