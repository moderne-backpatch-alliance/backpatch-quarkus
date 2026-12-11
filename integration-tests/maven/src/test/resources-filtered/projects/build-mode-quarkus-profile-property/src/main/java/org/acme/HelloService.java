package org.acme;

import io.quarkus.arc.profile.IfBuildProfile;

import javax.enterprise.context.ApplicationScoped;

@IfBuildProfile("foo")
@ApplicationScoped
public class HelloService {
    public String name() {
        return "from foo";
    }
}
