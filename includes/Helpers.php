<?php
// Helpers for LearnPress Google Login
// Comments: English only per user's instruction
if (!defined('ABSPATH')) { exit; }

class LPG_Helpers {

    // Option key
    public static function option_key() { return 'lpg_settings'; }

    public static function get_settings() {
        $defaults = [
            'client_id' => '',
            'client_secret' => '',
            'redirect_uri' => '',
            'auto_link_email' => 'yes',
            'default_role' => 'subscriber',
            'allowed_domains' => '',
            'post_login_redirect' => '',
        ];
        $opts = get_option(self::option_key(), []);
        return wp_parse_args($opts, $defaults);
    }

    public static function update_settings($data) {
        update_option(self::option_key(), $data);
    }

    // Minimal cookie-based "session"
    public static function ensure_session_cookie() {
        if (!isset($_COOKIE['lpg_session'])) {
            $sid = wp_generate_password(32, false, false);
            setcookie('lpg_session', $sid, time() + DAY_IN_SECONDS, COOKIEPATH ? COOKIEPATH : '/', COOKIE_DOMAIN, is_ssl(), true);
            $_COOKIE['lpg_session'] = $sid;
        }
        return sanitize_text_field($_COOKIE['lpg_session']);
    }

    public static function transient_key($sid) {
        return 'lpg_sess_' . md5($sid);
    }

    public static function set_session_data($data) {
        $sid = self::ensure_session_cookie();
        set_transient(self::transient_key($sid), $data, 15 * MINUTE_IN_SECONDS);
        return $sid;
    }

    public static function get_session_data() {
        if (empty($_COOKIE['lpg_session'])) return false;
        $sid = sanitize_text_field($_COOKIE['lpg_session']);
        return get_transient(self::transient_key($sid));
    }

    public static function clear_session_data() {
        if (empty($_COOKIE['lpg_session'])) return;
        delete_transient(self::transient_key(sanitize_text_field($_COOKIE['lpg_session'])));
    }

    // Build authorization URL for Google OAuth 2.0 w/ PKCE
    public static function build_auth_url($state, $nonce, $code_challenge, $redirect_uri, $client_id) {
        $params = [
            'client_id' => $client_id,
            'redirect_uri' => $redirect_uri,
            'response_type' => 'code',
            'scope' => 'openid email profile',
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => $code_challenge,
            'code_challenge_method' => 'S256',
            'access_type' => 'offline',
        ];
        return 'https://accounts.google.com/o/oauth2/v2/auth?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    // Exchange code -> tokens
    public static function exchange_code_for_tokens($code, $redirect_uri, $client_id, $client_secret, $code_verifier) {
        $body = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $redirect_uri,
            'client_id' => $client_id,
            'code_verifier' => $code_verifier,
        ];
        if (!empty($client_secret)) {
            $body['client_secret'] = $client_secret;
        }
        $resp = wp_remote_post('https://oauth2.googleapis.com/token', [
            'timeout' => 20,
            'headers' => [ 'Content-Type' => 'application/x-www-form-urlencoded' ],
            'body' => http_build_query($body, '', '&', PHP_QUERY_RFC3986),
        ]);

        if (is_wp_error($resp)) return $resp;
        $code = wp_remote_retrieve_response_code($resp);
        $json = json_decode(wp_remote_retrieve_body($resp), true);
        if ($code !== 200) {
            return new WP_Error('lpg_token_error', 'Token exchange failed', $json);
        }
        return $json;
    }

    // Verify id_token via Google tokeninfo endpoint (simple base impl)
    public static function verify_id_token($id_token, $expected_client_id, $expected_nonce = null) {
        $resp = wp_remote_get('https://oauth2.googleapis.com/tokeninfo?id_token=' . rawurlencode($id_token), ['timeout' => 15]);
        if (is_wp_error($resp)) return $resp;
        $code = wp_remote_retrieve_response_code($resp);
        $json = json_decode(wp_remote_retrieve_body($resp), true);
        if ($code !== 200) {
            return new WP_Error('lpg_verify_error', 'Failed to verify id_token', $json);
        }

        // Basic claim checks
        if (empty($json['aud']) || $json['aud'] !== $expected_client_id) {
            return new WP_Error('lpg_claim_mismatch', 'audience mismatch');
        }
        if (!empty($expected_nonce) && (!isset($json['nonce']) || $json['nonce'] !== $expected_nonce)) {
            return new WP_Error('lpg_claim_mismatch', 'nonce mismatch');
        }
        if (isset($json['exp']) && time() >= intval($json['exp'])) {
            return new WP_Error('lpg_token_expired', 'id_token expired');
        }
        return $json; // contains sub, email, email_verified, name, picture, etc.
    }

    public static function random_urlsafe($bytes = 32) {
        return rtrim(strtr(base64_encode(random_bytes($bytes)), '+/', '-_'), '=');
    }

    public static function base64url($bin) {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function code_challenge_from_verifier($verifier) {
        return self::base64url(hash('sha256', $verifier, true));
    }

    public static function redirect($url) {
        wp_safe_redirect($url);
        exit;
    }

    // Return site login redirect (front) or dashboard
    public static function post_login_redirect_url() {
        $settings = self::get_settings();
        $url = !empty($settings['post_login_redirect']) ? $settings['post_login_redirect'] : home_url('/');
        return $url;
    }
}
