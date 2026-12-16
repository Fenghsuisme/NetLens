<?php
function parse($obj, $xml) {
    $p = xml_parser_create();
    // ruleid: compat-php84-xml-set-object
    xml_set_object($p, $obj);
    xml_parse($p, $xml);
}
