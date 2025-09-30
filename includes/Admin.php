<?php
// Admin settings page
// Comments: English only per user's instruction
if (!defined('ABSPATH')) { exit; }

class LPG_Admin {

    public function __construct() {
        add_action('admin_menu', [$this, 'add_menu']);
        add_action('admin_init', [$this, 'register_settings']);
    }

    public function add_menu() {
        add_options_page(
            __('LP Google Login', 'lp-google-login'),
            __('LP Google Login', 'lp-google-login'),
            'manage_options',
            'lpg-settings',
            [$this, 'render_settings_page']
        );
    }

    public function register_settings() {
        register_setting('lpg_settings_group', LPG_Helpers::option_key());

        add_settings_section('lpg_main', __('Main Settings', 'lp-google-login'), function() {
            echo '<p>' . esc_html__('Configure Google OAuth 2.0 for WordPress/LearnPress.', 'lp-google-login') . '</p>';
        }, 'lpg-settings');

        add_settings_field('client_id', __('Client ID', 'lp-google-login'), [$this, 'field_text'], 'lpg-settings', 'lpg_main', ['key'=>'client_id']);
        add_settings_field('client_secret', __('Client Secret', 'lp-google-login'), [$this, 'field_text'], 'lpg-settings', 'lpg_main', ['key'=>'client_secret']);
        add_settings_field('redirect_uri', __('Redirect URI', 'lp-google-login'), [$this, 'field_text'], 'lpg-settings', 'lpg_main', ['key'=>'redirect_uri', 'placeholder'=> esc_attr(self::suggest_redirect_uri())]);
        add_settings_field('allowed_domains', __('Allowed Domains (comma-separated)', 'lp-google-login'), [$this, 'field_text'], 'lpg-settings', 'lpg_main', ['key'=>'allowed_domains', 'placeholder'=>'example.com,school.edu']);
        add_settings_field('auto_link_email', __('Auto-link by email', 'lp-google-login'), [$this, 'field_checkbox'], 'lpg-settings', 'lpg_main', ['key'=>'auto_link_email']);
        add_settings_field('default_role', __('Default role for new users', 'lp-google-login'), [$this, 'field_role'], 'lpg-settings', 'lpg_main', ['key'=>'default_role']);
        add_settings_field('post_login_redirect', __('Post-login redirect URL', 'lp-google-login'), [$this, 'field_text'], 'lpg-settings', 'lpg_main', ['key'=>'post_login_redirect', 'placeholder'=> home_url('/')]);
    }

    public function field_text($args) {
        $key = $args['key'];
        $placeholder = isset($args['placeholder']) ? $args['placeholder'] : '';
        $opts = LPG_Helpers::get_settings();
        printf('<input type="text" class="regular-text" name="%s[%s]" value="%s" placeholder="%s" />',
            esc_attr(LPG_Helpers::option_key()),
            esc_attr($key),
            esc_attr($opts[$key]),
            esc_attr($placeholder)
        );
        if ($key === 'redirect_uri') {
            echo '<p class="description">' . esc_html__('Recommended:', 'lp-google-login') . ' ' . esc_html(self::suggest_redirect_uri()) . '</p>';
        }
    }

    public function field_checkbox($args) {
        $key = $args['key'];
        $opts = LPG_Helpers::get_settings();
        printf('<label><input type="checkbox" name="%s[%s]" value="yes" %s /> %s</label>',
            esc_attr(LPG_Helpers::option_key()),
            esc_attr($key),
            checked($opts[$key], 'yes', false),
            esc_html__('Enable', 'lp-google-login')
        );
    }

    public function field_role($args) {
        $key = $args['key'];
        $opts = LPG_Helpers::get_settings();
        wp_dropdown_roles($opts[$key]);
        echo '<p class="description">' . esc_html__('Choose the default role for new users created via Google login.', 'lp-google-login') . '</p>';
    }

    public function render_settings_page() {
        ?>
        <div class="wrap">
            <h1><?php esc_html_e('LearnPress Google Login Settings', 'lp-google-login'); ?></h1>
            <form method="post" action="options.php">
                <?php
                settings_fields('lpg_settings_group');
                do_settings_sections('lpg-settings');
                submit_button();
                ?>
            </form>
            <hr/>
            <h2><?php esc_html_e('Usage', 'lp-google-login'); ?></h2>
            <p><?php esc_html_e('Place the button anywhere with shortcode:', 'lp-google-login'); ?> <code>[lp_google_login_button]</code></p>
            <p><?php esc_html_e('Add on login page automatically (already hooked).', 'lp-google-login'); ?></p>
            <p><?php esc_html_e('Redirect URI must match exactly in Google Cloud Console (OAuth consent screen / credentials).', 'lp-google-login'); ?></p>
        </div>
        <?php
    }

    public static function suggest_redirect_uri() {
        return home_url('/wp-json/lp-google/v1/callback');
    }
}
