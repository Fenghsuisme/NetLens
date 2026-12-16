<?php
function conn() {
    // ruleid: compat-php83-ldap-connect-host-port
    return ldap_connect('ldap.example.com', 389);
}
