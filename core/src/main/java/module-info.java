/**
 * Core module for the StupidlySimpleOAuth2 client library.
 */
@SuppressWarnings("module")
module net.nikomitk.ssoauth2 {
    requires com.fasterxml.jackson.annotation;
    requires java.net.http;
    requires jdk.httpserver;
    requires com.fasterxml.jackson.databind;
    requires static lombok;
    requires static org.jetbrains.annotations;
    requires java.desktop;
    requires java.base;

    exports net.nikomitk.ssoauth2.dto;
    exports net.nikomitk.ssoauth2.flows;
    exports net.nikomitk.ssoauth2.util;
    exports net.nikomitk.ssoauth2.security;
    exports net.nikomitk.ssoauth2.exception;
    exports net.nikomitk.ssoauth2.states;
    exports net.nikomitk.ssoauth2.flows.types;
    exports net.nikomitk.ssoauth2.tokens;
    exports net.nikomitk.ssoauth2.configuration;

    opens net.nikomitk.ssoauth2.dto to com.fasterxml.jackson.databind;
}