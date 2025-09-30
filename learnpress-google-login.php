<?php
/*
Plugin Name: LearnPress Google Login Add-on
Description: Enable Google Sign-In (OAuth 2.0 / OIDC) for LearnPress/WordPress users with Authorization Code + PKCE flow.
Version: 1.0.0
Author: Your Company
Text Domain: lp-google-login
*/

if (!defined('ABSPATH')) { exit; }

define('LPG_PLUGIN_VERSION', '1.0.0');
define('LPG_PLUGIN_FILE', __FILE__);
define('LPG_PLUGIN_DIR', plugin_dir_path(__FILE__));
define('LPG_PLUGIN_URL', plugin_dir_url(__FILE__));

// Check for LearnPress dependency on activation
register_activation_hook(__FILE__, 'lpg_activation_check');

function lpg_activation_check() {
    if (!defined('LP_PLUGIN_FILE')) {
        deactivate_plugins(plugin_basename(__FILE__));
        wp_die(__('LearnPress Google Login requires LearnPress plugin to be installed and active.', 'lp-google-login'));
    }
}

require_once LPG_PLUGIN_DIR . 'includes/Helpers.php';
require_once LPG_PLUGIN_DIR . 'includes/Admin.php';
require_once LPG_PLUGIN_DIR . 'includes/Auth.php';

class LP_Google_Login_Plugin {
    public function __construct() {
        // Admin settings
        new LPG_Admin();

        // Auth routes / flow
        new LPG_Auth();

        // Shortcode for button
        add_shortcode('lp_google_login_button', [$this, 'render_login_button']);

        // Add button on default WP login form (optional)
        add_action('login_form', [$this, 'echo_login_button']);

        // Enqueue assets
        add_action('wp_enqueue_scripts', [$this, 'enqueue_assets']);
        add_action('login_enqueue_scripts', [$this, 'enqueue_assets']);
    }

    public function enqueue_assets() {
        wp_register_style('lpg-style', LPG_PLUGIN_URL . 'assets/css/lpg.css', [], LPG_PLUGIN_VERSION);
        wp_enqueue_style('lpg-style');
    }

    /**
     * Render the "Continue with Google" button (shortcode)
     * Usage: [lp_google_login_button]
     */
    public function render_login_button() {
        $login_url = esc_url( LPG_Auth::start_url() );
        $btn_text = esc_html__('Continue with Google', 'lp-google-login');
        $html = '<div class="lpg-google-button-wrap">';
        $html .= '<a class="button lpg-google-button" href="' . $login_url . '">';
        $html .= '<span class="lpg-google-icon" aria-hidden="true">🔒</span>' . $btn_text;
        $html .= '</a></div>';
        return $html;
    }

    public function echo_login_button() {
        echo $this->render_login_button();
    }
}

function lpg_init_plugin() {
    static $instance = null;
    if ($instance === null) {
        $instance = new LP_Google_Login_Plugin();
    }
    return $instance;
}
add_action('plugins_loaded', 'lpg_init_plugin');
