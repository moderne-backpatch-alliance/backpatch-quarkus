package io.quarkus.vertx.http.security;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.URL;
import java.time.Duration;
import java.util.List;

import javax.enterprise.context.ApplicationScoped;
import javax.enterprise.event.Observes;
import javax.inject.Inject;

import org.jboss.shrinkwrap.api.ShrinkWrap;
import org.jboss.shrinkwrap.api.asset.StringAsset;
import org.jboss.shrinkwrap.api.spec.JavaArchive;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import io.quarkus.builder.Version;
import io.quarkus.maven.dependency.Dependency;
import io.quarkus.security.test.utils.TestIdentityController;
import io.quarkus.security.test.utils.TestIdentityProvider;
import io.quarkus.test.QuarkusUnitTest;
import io.quarkus.test.common.http.TestHTTPResource;
import io.vertx.core.Vertx;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.client.WebClient;

public class PathMatchingHttpSecurityPolicyTest {

    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(20);
    private static final String APP_PROPS = "quarkus.http.auth.permission.authenticated.paths=/\n" +
            "quarkus.http.auth.permission.authenticated.policy=authenticated\n" +
            "quarkus.http.auth.permission.public.paths=/api*\n" +
            "quarkus.http.auth.permission.public.policy=permit\n" +
            "quarkus.http.auth.permission.foo.paths=/api/foo/bar\n" +
            "quarkus.http.auth.permission.foo.policy=authenticated\n" +
            "quarkus.http.auth.permission.baz.paths=/api/baz\n" +
            "quarkus.http.auth.permission.baz.policy=authenticated\n" +
            "quarkus.http.auth.permission.baz-percent-enc.policy=authenticated\n" +
            "quarkus.http.auth.permission.baz-percent-enc.paths=/api/baz%3Bv=1.1\n" +
            "quarkus.http.auth.permission.static-resource.paths=/static-file.html\n" +
            "quarkus.http.auth.permission.static-resource.policy=authenticated\n" +
            "quarkus.http.auth.permission.fubar.paths=/api/fubar/baz*\n" +
            "quarkus.http.auth.permission.fubar.policy=authenticated\n" +
            "quarkus.http.auth.permission.management.paths=/q/*\n" +
            "quarkus.http.auth.permission.management.policy=authenticated\n";
    private static WebClient client;

    @RegisterExtension
    static QuarkusUnitTest test = new QuarkusUnitTest().setArchiveProducer(() -> ShrinkWrap.create(JavaArchive.class)
            .addClasses(TestIdentityController.class, TestIdentityProvider.class, PathHandler.class,
                    RouteHandler.class)
            .addAsResource("static-file.html", "META-INF/resources/static-file.html")
            .addAsResource(new StringAsset(APP_PROPS), "application.properties")).setForcedDependencies(List.of(
                    Dependency.of("io.quarkus", "quarkus-smallrye-health", Version.getVersion()),
                    Dependency.of("io.quarkus", "quarkus-smallrye-openapi", Version.getVersion())));

    @BeforeAll
    public static void setup() {
        TestIdentityController.resetRoles().add("test", "test", "test");
    }

    @AfterAll
    public static void cleanup() {
        if (client != null) {
            client.close();
        }
    }

    @Inject
    Vertx vertx;

    @TestHTTPResource
    URL url;

    private WebClient getClient() {
        if (client == null) {
            client = WebClient.create(vertx);
        }
        return client;
    }

    @ParameterizedTest
    @ValueSource(strings = {
            // path policy without wildcard
            "/api/foo//bar", "/api/foo///bar", "/api/foo////bar", "/api/foo/////bar", "//api/foo/bar", "///api/foo/bar",
            "////api/foo/bar", "//api//foo//bar", "//api/foo//bar",
            // path policy with wildcard
            "/api/fubar/baz", "/api/fubar/baz/", "/api/fubar/baz//", "/api/fubar/baz/.", "/api/fubar/baz////.",
            "/api/fubar/baz/bar",
            // routes defined for exact paths
            "/api/baz", "//api/baz", "///api////baz", "/api//baz",
            // zero length path
            "", "/?one=two",
            // empty segments only are match with path policy for '/'
            "/", "///", "////", "/////"
    })
    public void testEmptyPathSegments(String path) {
        assurePath(path, 401);
        assurePathAuthenticated(path);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            // path policy without wildcard
            "/api;/foo;//bar;", "/api;/foo;///bar;", "/api;/foo;////bar;", "/api;/foo;/////bar;", "//api;/foo;/bar;",
            "///api;/foo;/bar;",
            "////api;/foo;/bar;", "//api;//foo;//bar;", "//api;/foo;//bar;",
            "/api;param/foo;param//bar;param", "/api;param/foo;param///bar;param", "/api;param/foo;param////bar;param",
            "/api;param/foo;param/////bar;param", "//api;param/foo;param/bar;param", "///api;param/foo;param/bar;param",
            "////api;param/foo;param/bar;param", "//api;param//foo;param//bar;param", "//api;param/foo;param//bar;param",
            // path policy with wildcard
            "/api;/fubar;/baz;", "/api;/fubar;/baz;/;", "/api;/fubar;/baz;//;", "/api;/fubar;/baz;/.", "/api;/fubar;/baz;////.",
            "/api;/fubar;/baz;/bar;",
            "/api;param/fubar;param/baz;param", "/api;param/fubar;param/baz;param/", "/api;param/fubar;param/baz;param//",
            "/api;param/fubar;param/baz;param/.", "/api;param/fubar;param/baz;param////.",
            "/api;param/fubar;param/baz;param/bar;param",
            // routes defined for exact paths
            "/api;/baz;", "//api;/baz;", "///api;////baz;", "/api;//baz;",
            "/api;param/baz;param", "//api;param/baz;param", "///api;param////baz;param", "/api;param//baz;param",
            // zero length path
            "/;?one=two",
            "/;param?one=two",
            // empty segments only are match with path policy for '/'
            "/;", "///;", "////;", "/////;",
            "/;param", "///;param", "////;param", "/////;param"
    })
    public void testEmptyPathSegmentsWithMatrix(String path) {
        assurePath(path, 401);
        assurePathAuthenticated(path);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/api/foo/./bar", "/../api/foo///bar", "/api/./foo/.///bar", "/api/foo/./////bar", "/api/fubar/baz/.",
            "/..///api/foo/bar", "////../../api/foo/bar", "/./api//foo//bar", "//api/foo/./bar",
            "/.", "/..", "/./", "/..//", "/.///", "/..////", "/./////"
    })
    public void testDotPathSegments(String path) {
        assurePath(path, 401);
        assurePathAuthenticated(path);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/api;/foo;/./bar;", "/../api;/foo;///bar;", "/api;/./foo;/.///bar;", "/api;/foo;/./////bar;",
            "/api;/fubar;/baz;/.",
            "/api;param/foo;param/./bar;param", "/../api;param/foo;param///bar;param", "/api;param/./foo;param/.///bar;param",
            "/api;param/foo;param/./////bar;param", "/api;param/fubar;param/baz;param/.",
            "/..///api;/foo;/bar;", "////../../api;/foo;/bar;", "/./api;//foo;//bar;", "//api;/foo;/./bar;",
            "/..///api;param/foo;param/bar;param", "////../../api;param/foo;param/bar;param",
            "/./api;param//foo;param//bar;param",
            "//api;param/foo;param/./bar;param"
    })
    public void testDotPathSegmentsWithMatrix(String path) {
        assurePath(path, 401);
        assurePathAuthenticated(path);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/static-file.html", "//static-file.html", "///static-file.html"
    })
    public void testStaticResource(String path) {
        assurePath(path, 401);
        assurePathAuthenticated(path);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/static-file.html;", "//static-file.html;", "///static-file.html;",
            "/static-file.html;param", "//static-file.html;param", "///static-file.html;param"
    })
    public void testStaticResourceWithParam(String path) {
        assurePath(path, 401);
        assurePathAuthenticated(path);
    }

    @Test
    public void testExactPathWithMatrixParams() {
        // /api/baz policy = authenticated; matrix params must not bypass it
        assurePath("/api/baz;v=1.1", 401);
        assurePath("/api/baz;", 401);
        assurePath("/api/baz;a=1;b=2", 401);
        assurePathAuthenticated("/api/baz;v=1.1");
        assurePathAuthenticated("/api/baz;");

        // /api/foo/bar policy = authenticated; matrix on intermediate and last segments
        assurePath("/api/foo;x=1/bar", 401);
        assurePath("/api/foo/bar;y=2", 401);
        assurePath("/api/foo;x=1/bar;y=2", 401);
        assurePathAuthenticated("/api/foo;x=1/bar");
        assurePathAuthenticated("/api/foo/bar;y=2");
        assurePathAuthenticated("/api/foo;x=1/bar;y=2");
    }

    @Test
    public void testEncodedSemicolon() {
        // /api/baz policy = authenticated; matrix params must not bypass it
        assurePath("/api/baz;v=1.1", 401);
        assurePathAuthenticated("/api/baz;v=1.1");
        // %3B is not matrix parameter therefore requires a dedicated policy
        assurePath("/api/baz%3Bv=1.1", 401);
        assurePathAuthenticated("/api/baz%3Bv=1.1");
    }

    @Test
    public void testWildcardSuffixPathWithMatrixParams() {
        // /api/fubar/baz* policy = authenticated

        assurePath("/api/fubar/baz;v=1", 401);
        assurePath("/api/fubar;x=1/baz", 401);
        assurePath("/api/fubar/baz/extra;v=1", 401);
        assurePathAuthenticated("/api/fubar/baz;v=1");
        assurePathAuthenticated("/api/fubar;x=1/baz");
    }

    @Test
    public void testStaticResourceWithMatrixParams() {
        // /static-file.html policy = authenticated
        assurePath("/static-file.html;v=1", 401);
        assurePathAuthenticated("/static-file.html;v=1");
    }

    @Test
    public void testRootPathWithMatrixParams() {
        // / policy = authenticated
        assurePath("/;v=1", 401);
        assurePath("/;", 401);
        assurePathAuthenticated("/;v=1");
    }

    @Test
    public void testPermittedPathWithMatrixParams() {
        // /api* policy = permit; must still be permitted with matrix params
        assurePath("/api/something;v=1", 200);
        assurePath("/api;v=1/something", 200);
    }

    @Test
    public void testMatrixParamsWithMultipleSlashes() {
        assurePath("//api;x=1//baz;y=2", 401);
        assurePath("///api;x=1/foo;y=2/bar;z=3", 401);
        assurePathAuthenticated("//api;x=1//baz;y=2");
        assurePathAuthenticated("///api;x=1/foo;y=2/bar;z=3");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "///q/openapi", "/q///openapi", "/q/openapi/", "/q/openapi///"
    })
    public void testOpenApiPath(String path) {
        assurePath(path, 401);
        assurePathAuthenticated(path, "openapi");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/q/health", "/q/health/live", "/q/health/ready", "//q/health", "///q/health", "///q///health",
            "/q/health/", "/q///health/", "/q///health////live"
    })
    public void testHealthCheckPaths(String path) {
        assurePath(path, 401);
        assurePathAuthenticated(path, "UP");
    }

    @Test
    public void testMiscellaneousPaths() {
        // /api/baz/ is different resource than secured /api/baz, therefore request should succeed
        assurePath("/api/baz/", 200);
    }

    @ApplicationScoped
    public static class RouteHandler {
        public void setup(@Observes Router router) {
            router.route("/api/baz").order(-1).handler(rc -> rc.response().end("/api/baz response"));
        }
    }

    private void assurePath(String path, int expectedStatusCode) {
        assurePath(path, expectedStatusCode, null, false);
    }

    private void assurePathAuthenticated(String path) {
        assurePath(path, 200, null, true);
    }

    private void assurePathAuthenticated(String path, String body) {
        assurePath(path, 200, body, true);
    }

    private void assurePath(String path, int expectedStatusCode, String body, boolean auth) {
        var req = getClient().get(url.getPort(), url.getHost(), path);
        if (auth) {
            req.basicAuthentication("test", "test");
        }
        var result = req.send();
        await().atMost(REQUEST_TIMEOUT).until(result::isComplete);
        assertEquals(expectedStatusCode, result.result().statusCode(), path);
        if (body != null) {
            Assertions.assertTrue(result.result().bodyAsString().contains(body), path);
        }
    }

}
