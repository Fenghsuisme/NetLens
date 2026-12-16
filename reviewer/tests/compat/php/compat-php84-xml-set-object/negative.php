<?php
function parse($obj, $xml) {
    $p = xml_parser_create();
    xml_set_element_handler($p, [$obj, 'start'], [$obj, 'end']);
    xml_parse($p, $xml);
}
