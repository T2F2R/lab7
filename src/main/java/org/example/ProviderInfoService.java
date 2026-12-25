package org.example;

import java.security.Provider;
import java.security.Security;

public class ProviderInfoService {

    public void printProviders() {
        for (Provider p : Security.getProviders()) {
            System.out.printf("%s %s: %s (%d)%n",
                    p.getName(), p.getVersionStr(), p.getInfo(), p.getServices().size());
            p.getServices().stream()
                    .map(s -> s.getType() + " / " + s.getAlgorithm())
                    .sorted()
                    .forEach(System.out::println);
        }
    }
}