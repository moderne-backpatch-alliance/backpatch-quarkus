package io.quarkus.vertx.http.runtime.security;

import io.quarkus.security.identity.request.AuthenticationRequest;
import io.vertx.ext.web.RoutingContext;

public final class HttpSecurityUtils {
    public final static String ROUTING_CONTEXT_ATTRIBUTE = "quarkus.http.routing.context";

    private HttpSecurityUtils() {

    }

    /**
     * Removes matrix parameters from the path.
     * <p>
     * The path may contain one or more path segments separated by a forward slash `/`.
     * Each path segment may contain matrix parameters that are separated from the path value
     * by a semicolon ';' character.
     * <p>
     * When the current path segment contains a semicolon ';', it has all its data
     * removed starting from this semicolon character.
     * <p>
     * For example, passing both `/a;/b;` and `/a;a1=1;a2=2/b;b1=1;b2=2` paths to this function
     * produces the `/a/b` path.
     * <p>
     *
     * @param path the path that may contain matrix parameters.
     * @return the path without the matrix parameters.
     */
    public static String pathWithoutMatrixParams(String path) {
        if (path.indexOf(';') == -1) {
            return path;
        }
        StringBuilder sb = new StringBuilder(path.length());
        boolean inMatrix = false;
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c == ';') {
                inMatrix = true;
            } else if (c == '/') {
                inMatrix = false;
                sb.append(c);
            } else if (!inMatrix) {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    public static AuthenticationRequest setRoutingContextAttribute(AuthenticationRequest request, RoutingContext context) {
        request.setAttribute(ROUTING_CONTEXT_ATTRIBUTE, context);
        return request;
    }

    public static RoutingContext getRoutingContextAttribute(AuthenticationRequest request) {
        return request.getAttribute(ROUTING_CONTEXT_ATTRIBUTE);
    }
}
