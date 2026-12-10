<?php
/**
 * Focused test: can the weak non-IRI scheme check /(?:\w+script):/xi be evaded
 * by splitting "javascript:" with a control char (tab/newline), inside a
 * SMIL <set>/<animate> 'to'/'values' that targets an href at runtime?
 */
$ns = '\\blobfolio\\wp\\bm\\svg';

$payloads = array(
	// Control char between "java" and "script:" -> \w+script: cannot match
	// because the char right before "script" is not a word char.
	'set-to-tab'      => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a><set attributeName="xlink:href" to="java&#9;script:alert(1)"/><text x="0" y="20">click</text></a></svg>',
	'set-to-newline'  => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a><set attributeName="xlink:href" to="java&#10;script:alert(1)"/><text x="0" y="20">click</text></a></svg>',
	'set-to-cr'       => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a><set attributeName="xlink:href" to="java&#13;script:alert(1)"/><text x="0" y="20">click</text></a></svg>',
	'animate-values'  => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a><animate attributeName="xlink:href" values="java&#9;script:alert(1)" begin="0s" dur="1s"/><text x="0" y="20">click</text></a></svg>',
	'set-to-href'     => '<svg xmlns="http://www.w3.org/2000/svg"><a><set attributeName="href" to="java&#9;script:alert(1)"/><text x="0" y="20">click</text></a></svg>',
	// Control char as actual literal byte in source (not entity)
	'set-to-rawtab'   => "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\"><a><set attributeName=\"xlink:href\" to=\"java\tscript:alert(1)\"/><text x=\"0\" y=\"20\">click</text></a></svg>",
	// Baseline that SHOULD be caught (no split)
	'set-to-plain'    => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a><set attributeName="xlink:href" to="javascript:alert(1)"/><text>click</text></a></svg>',
);

foreach ($payloads as $name => $p) {
	$out = call_user_func(array($ns, 'sanitize'), $p, false);
	if (!is_string($out)) { echo str_pad($name,16)." | REJECTED\n"; continue; }

	// Does the output still carry a 'to'/'values' whose whitespace-stripped
	// form yields the javascript: scheme (what a browser URL parser does)?
	$ws_stripped = preg_replace('/[\x00-\x20]/', '', html_entity_decode($out, ENT_QUOTES|ENT_HTML5, 'UTF-8'));
	$exec = (stripos($ws_stripped, 'javascript:alert') !== false);

	echo str_pad($name,16), ' | ', ($exec ? '*** SURVIVED (browser would see javascript:) ***' : 'neutralized'), "\n";
	echo '    OUT: ', (strlen($out)>280?substr($out,0,280).'…':$out), "\n";
}
