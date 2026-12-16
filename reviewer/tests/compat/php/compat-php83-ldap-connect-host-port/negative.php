<?php
function conn() {
    return ldap_connect('ldap://ldap.example.com:389');
}
