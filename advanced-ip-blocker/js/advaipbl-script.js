jQuery(document).ready(function ($) {

    const ajax_obj = window.advaipbl_ajax_obj || {};

    // ========================================================================
    // CUSTOM MODAL AND NOTIFICATIONS
    // ========================================================================
    // Delegated to admin-core.js (window.AdvaipblAdmin)

    // ========================================================================
    // MAP MODAL MANAGEMENT
    // ========================================================================

    $('.wrap').on('click', '.advaipbl-btn-map', function (e) {
        e.preventDefault();
        const lat = $(this).data('lat');
        const lon = $(this).data('lon');
        if (!lat || !lon) return;

        const url = `https://www.openstreetmap.org/export/embed.html?bbox=${lon - 0.01},${lat - 0.01},${lon + 0.01},${lat + 0.01}&layer=mapnik&marker=${lat},${lon}`;
        $('#mapModalFrame').attr('src', url);
        $('#mapModal').css('display', 'flex');
    });

    function closeModal() {
        $('#mapModal').hide();
        $('#mapModalFrame').attr('src', '');
    }

    $('#closeModalBtn').on('click', closeModal);
    $('#mapModal').on('click', function (e) {
        if (e.target.id === 'mapModal') {
            closeModal();
        }
    });

    // ========================================================================
    // AJAX ACTIONS TO CLOSE SESSIONS (USING MODAL)
    // ========================================================================

    const ajaxHandler = function (action, data, nonceValue) {
        const postData = { action: action, nonce: nonceValue, ...data };
        const buttonsToDisable = $('.advaipbl-btn-close-single-session, .advaipbl-btn-close-user, #advaipbl-close-all-btn, #advaipbl-close-role-btn');
        buttonsToDisable.prop('disabled', true);

        $.post(ajax_obj.ajax_url, postData)
            .done(function (response) {
                if (response.success) {
                    location.reload();
                } else {
                    let errorMessage = "An unknown error occurred.";
                    if (response.data) {
                        errorMessage = response.data.message || (typeof response.data === 'string' ? response.data : errorMessage);
                    }
                    window.AdvaipblAdmin.showAdminNotice("Error: " + errorMessage, 'error');
                    buttonsToDisable.prop('disabled', false);
                }
            })
            .fail(function (jqXHR, textStatus, errorThrown) {
                window.AdvaipblAdmin.showAdminNotice("Communication error while executing the action: " + textStatus + " - " + errorThrown, 'error');
                buttonsToDisable.prop('disabled', false);
            });
    };

    $('.wrap').on('click', '.advaipbl-btn-close-single-session', function () {
        const userId = $(this).data('user-id');
        const verifier = $(this).data('verifier');
        const isCurrent = String($(this).data('is-current')) === '1';
        window.AdvaipblAdmin.showConfirmModal({
            title: ajax_obj.title_close_single_session,
            message: isCurrent ? ajax_obj.text_confirm_close_current_session : ajax_obj.text_confirm_close_single_session,
            confirmText: ajax_obj.btn_close_single_session,
            onConfirm: function () {
                ajaxHandler('advaipbl_close_user_session', { user_id: userId, verifier: verifier }, ajax_obj.nonce_close_session);
            }
        });
    });

    $('.wrap').on('click', '.advaipbl-btn-close-user', function () {
        const userId = $(this).data('user-id');
        window.AdvaipblAdmin.showConfirmModal({
            // We use the new keys from the ajax_obj object
            title: ajax_obj.title_close_user,
            message: ajax_obj.text_confirm_close_user,
            confirmText: ajax_obj.btn_close_user,
            onConfirm: function () {
                ajaxHandler('advaipbl_close_user_session', { user_id: userId }, ajax_obj.nonce_close_session);
            }
        });
    });

    $('#advaipbl-close-all-btn').on('click', function () {
        window.AdvaipblAdmin.showConfirmModal({
            title: ajax_obj.title_close_all,
            message: ajax_obj.text_confirm_close_all,
            confirmText: ajax_obj.btn_close_all,
            onConfirm: function () {
                ajaxHandler('advaipbl_close_all_user_sessions', {}, ajax_obj.nonce_close_all);
            }
        });
    });

    $('#advaipbl-close-role-btn').on('click', function () {
        const role = $('#role-selector').val();
        if (!role) {
            // We use the translated string for the warning
            window.AdvaipblAdmin.showAdminNotice(ajax_obj.text_select_role, 'warning');
            return;
        }
        window.AdvaipblAdmin.showConfirmModal({
            title: ajax_obj.title_close_role,
            message: ajax_obj.text_confirm_close_role,
            confirmText: ajax_obj.btn_close_role,
            onConfirm: function () {
                ajaxHandler('advaipbl_close_sessions_by_role', { role: role }, ajax_obj.nonce_close_by_role);
            }
        });
    });

    $('#advaipbl-btn-clear-location-cache').on('click', function (e) {
        e.preventDefault();
        const $form = $('#advaipbl-clear-location-cache-form');
        window.AdvaipblAdmin.showConfirmModal({
            title: ajax_obj.title_clear_cache,
            message: ajax_obj.text_confirm_clear_cache,
            confirmText: ajax_obj.btn_clear_cache,
            onConfirm: function () {
                $form.submit();
            }
        });
    });

    /**
     * Handles the "items per page" selector change to reload the page.
     */
    function initPerPageSelector() {
        $('body').on('change', '.advaipbl-per-page-selector', function () {
            const $form = $(this).closest('form');
            if ($form.length) {
                $form.get(0).submit();
            }
        });
    }

    initPerPageSelector();

    $('body').on('click', '#advaipbl-copy-support-report-btn', function () {
        const $btn = $(this);
        const $textarea = $('#advaipbl-support-report-text');
        if (!$textarea.length) {
            return;
        }
        const reportText = $textarea.val();
        const originalHtml = $btn.html();
        const copiedText = $btn.data('copied-text') || 'Copied!';

        const showCopied = function () {
            $btn.text(copiedText);
            setTimeout(function () {
                $btn.html(originalHtml);
            }, 2000);
        };

        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(reportText).then(showCopied).catch(function () {
                $textarea.trigger('select');
                document.execCommand('copy');
                showCopied();
            });
        } else {
            $textarea.trigger('select');
            document.execCommand('copy');
            showCopied();
        }
    });

});