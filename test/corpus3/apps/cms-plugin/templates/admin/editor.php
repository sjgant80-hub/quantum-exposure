<?php
/**
 * Admin screen: the form builder.
 *
 * @var \Larchmere\Forms\Admin\EditorScreen $screen
 * @var string $nonce
 */

defined('ABSPATH') || exit;
?>
<div class="wrap lf-editor">
    <h1 class="wp-heading-inline"><?php echo esc_html($screen->title()); ?></h1>

    <?php if ($screen->isDirty()) : ?>
        <div class="notice notice-warning inline">
            <p><?php esc_html_e('You have unsaved changes.', 'larchmere-forms'); ?></p>
        </div>
    <?php endif; ?>

    <div id="lf-form-builder"
         data-form-id="<?php echo (int) $screen->formId(); ?>"
         data-rest-root="<?php echo esc_url($screen->restRoot()); ?>"
         data-nonce="<?php echo esc_attr($nonce); ?>"></div>

    <noscript>
        <p><?php esc_html_e('The form builder needs JavaScript.', 'larchmere-forms'); ?></p>
    </noscript>
</div>

<!-- Builder runtime from the CDN, pinned. Bump both hashes with the version (bin/pin-cdn). -->
<link rel="stylesheet"
      href="https://cdn.example.net/lf-builder/4.2.1/builder.min.css"
      integrity="sha384-Vb8kQ2mXr4TnL7yHc1pZs9dWf3gJ6uEo0aKiR5tNqM2xC8vB4hY7lD1jS6wF9eG3"
      crossorigin="anonymous">
<script src="https://cdn.example.net/lf-builder/4.2.1/builder.min.js"
        integrity="sha384-Hn3pW7cQ0zLr5KxT2bVy8mJd4sGa6fUe1iOk9RtNw3qZ5vX7hC0lB2jM4yS8gE6d"
        crossorigin="anonymous"
        defer></script>
