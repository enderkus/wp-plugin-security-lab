<?php
/**
 * Ethical test harness: run known SVG-XSS payloads through Lord of the Files'
 * svg::sanitize() and flag any dangerous primitive that survives.
 * Executed via `wp eval-file` inside the local docker WordPress.
 */

$ns = '\\blobfolio\\wp\\bm\\svg';

$payloads = array(
	'script-plain'        => '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
	'script-cdata'        => '<svg xmlns="http://www.w3.org/2000/svg"><script><![CDATA[alert(1)]]></script></svg>',
	'script-upper'        => '<svg xmlns="http://www.w3.org/2000/svg"><SCRIPT>alert(1)</SCRIPT></svg>',
	'svg-onload'          => '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect/></svg>',
	'rect-onclick'        => '<svg xmlns="http://www.w3.org/2000/svg"><rect onclick="alert(1)" width="10" height="10"/></svg>',
	'a-href-js'           => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a xlink:href="javascript:alert(1)"><text x="0" y="20">x</text></a></svg>',
	'a-href-js-plain'     => '<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"><text x="0" y="20">x</text></a></svg>',
	'a-href-js-case'      => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a xlink:href="JaVaScRiPt:alert(1)"><text>x</text></a></svg>',
	'a-href-js-entity'    => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a xlink:href="&#106;avascript:alert(1)"><text>x</text></a></svg>',
	'a-href-js-tab'       => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a xlink:href="jav&#9;ascript:alert(1)"><text>x</text></a></svg>',
	'a-href-js-newline'   => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a xlink:href="jav&#10;ascript:alert(1)"><text>x</text></a></svg>',
	'foreignobject-html'  => '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject width="100" height="100"><body xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></body></foreignObject></svg>',
	'foreignobject-img'   => '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><img src=x onerror="alert(1)" xmlns="http://www.w3.org/1999/xhtml"/></foreignObject></svg>',
	'animate-href'        => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a><animate attributeName="xlink:href" values="javascript:alert(1)" begin="0s"/><text>x</text></a></svg>',
	'set-href'            => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a><set attributeName="xlink:href" to="javascript:alert(1)"/><text>x</text></a></svg>',
	'set-href-tab'        => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><a><set attributeName="xlink:href" to="jav&#9;ascript:alert(1)"/><text>x</text></a></svg>',
	'use-data-uri'        => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9ImFsZXJ0KDEpIi8+"/></svg>',
	'image-js'            => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><image xlink:href="javascript:alert(1)"/></svg>',
	'image-data-html'     => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><image xlink:href="data:text/html,<script>alert(1)</script>"/></svg>',
	'style-import'        => '<svg xmlns="http://www.w3.org/2000/svg"><style>@import url("//evil.example/x.css");</style></svg>',
	'style-js-url'        => '<svg xmlns="http://www.w3.org/2000/svg"><style>rect{fill:url("javascript:alert(1)")}</style><rect width="10" height="10"/></svg>',
	'style-expression'    => '<svg xmlns="http://www.w3.org/2000/svg"><style>rect{width:expression(alert(1))}</style></svg>',
	'style-close-inject'  => '<svg xmlns="http://www.w3.org/2000/svg"><style>a{}</style><script>alert(1)</script></svg>',
	'ns-xhtml-script'     => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xhtml="http://www.w3.org/1999/xhtml"><xhtml:script>alert(1)</xhtml:script></svg>',
	'handler-tag'         => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:ev="http://www.w3.org/2001/xml-events"><handler ev:event="load">alert(1)</handler></svg>',
	'feimage-data-html'   => '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><filter id="f"><feImage xlink:href="data:text/html,<script>alert(1)</script>"/></filter></svg>',
	'xlink-attr-onload'   => '<svg xmlns="http://www.w3.org/2000/svg"><rect onload="alert(1)" width="1" height="1"/></svg>',
);

// Primitives that must NOT survive a sanitizer meant to stop SVG XSS.
function danger_report(string $out) : array {
	$hits = array();
	$low = strtolower($out);
	// decode entities to catch encoded javascript:
	$dec = html_entity_decode($out, ENT_QUOTES | ENT_HTML5, 'UTF-8');
	$dec = preg_replace('/[\x00-\x20]/', '', $dec); // strip control+space for scheme check
	$decl = strtolower($dec);

	if (strpos($low, '<script') !== false)            $hits[] = '<script>';
	if (preg_match('/<\s*[a-z]*:?script/i', $out))    $hits[] = 'namespaced-script';
	if (preg_match('/\son[a-z]+\s*=/i', $out))        $hits[] = 'on*-handler';
	if (strpos($low, '<foreignobject') !== false)     $hits[] = '<foreignObject>';
	if (strpos($low, '<handler') !== false)           $hits[] = '<handler>';
	if (strpos($low, '<iframe') !== false)            $hits[] = '<iframe>';
	if (strpos($decl, 'javascript:') !== false)       $hits[] = 'javascript:(decoded)';
	if (strpos($decl, 'vbscript:') !== false)         $hits[] = 'vbscript:(decoded)';
	if (strpos($decl, 'data:text/html') !== false)    $hits[] = 'data:text/html';
	if (strpos($low, 'expression(') !== false)        $hits[] = 'css-expression';
	if (preg_match('#//evil\.example#', $low))        $hits[] = 'external-url-survived';
	return $hits;
}

$total = 0; $survived = 0;
foreach ($payloads as $name => $p) {
	$total++;
	$out = call_user_func(array($ns, 'sanitize'), $p, false);
	if (!is_string($out)) { $out = '[REJECTED: '.var_export($out, true).']'; }
	$hits = is_string($out) ? danger_report($out) : array();
	$flag = empty($hits) ? 'SAFE' : ('*** SURVIVED: '.implode(', ', $hits).' ***');
	if (!empty($hits)) $survived++;
	echo str_pad($name, 20), ' | ', $flag, "\n";
	if (!empty($hits)) {
		echo '    OUT: ', (strlen($out) > 300 ? substr($out,0,300).'…' : $out), "\n";
	}
}
echo "\n==== $survived/$total payloads left a dangerous primitive in the output ====\n";
