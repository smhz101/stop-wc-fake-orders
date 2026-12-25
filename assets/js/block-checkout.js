/**
 * Honeypot and CAPTCHA fields for the WooCommerce block checkout.
 *
 * The answers travel with the order request in extensions.swfo and are checked on the server.
 */
( function () {
	'use strict';

	var cfg = window.swfoCheckout;
	if ( ! cfg || ! window.wp || ! window.wp.data ) {
		return;
	}

	var values = {};
	if ( cfg.honeypot ) {
		values.hp = '';
	}
	if ( cfg.captcha ) {
		values.captcha = '';
		values.captcha_nonce = cfg.captcha.nonce;
	}

	function send() {
		var store = window.wp.data.dispatch( 'wc/store/checkout' );
		// Older WooCommerce versions use the second name.
		var set = store && ( store.setExtensionData || store.__internalSetExtensionData );
		if ( set ) {
			set( 'swfo', Object.assign( {}, values ) );
		}
	}

	function input( id, key ) {
		var el = document.createElement( 'input' );
		el.type = 'text';
		el.id = id;
		el.autocomplete = 'off';
		el.addEventListener( 'input', function () {
			values[ key ] = el.value.trim();
			send();
		} );
		return el;
	}

	var box = document.createElement( 'div' );
	box.className = 'swfo-block-checkout';

	if ( cfg.honeypot ) {
		var trap = document.createElement( 'div' );
		trap.style.display = 'none';
		var hp = input( 'swfo-hp', 'hp' );
		hp.name = 'swfo_hp';
		hp.tabIndex = -1;
		trap.appendChild( hp );
		box.appendChild( trap );
	}

	if ( cfg.captcha ) {
		var label = document.createElement( 'label' );
		label.htmlFor = 'swfo-captcha';
		label.textContent = cfg.label + ' ' + cfg.captcha.question + ' = ';
		var answer = input( 'swfo-captcha', 'captcha' );
		answer.required = true;
		answer.style.cssText = 'width:80px;height:40px;padding:0 10px;font-size:16px;box-sizing:border-box';
		var row = document.createElement( 'p' );
		row.style.cssText = 'margin:0 0 16px;font-size:16px';
		row.appendChild( label );
		row.appendChild( answer );
		box.appendChild( row );
	}

	// The checkout is drawn later, and can be drawn again, so put the fields back when they are missing.
	function place() {
		var actions = document.querySelector( '.wc-block-checkout__actions' );
		if ( actions && ! box.isConnected ) {
			actions.parentNode.insertBefore( box, actions );
			send();
		}
	}

	new MutationObserver( place ).observe( document.body, { childList: true, subtree: true } );
	place();
}() );
