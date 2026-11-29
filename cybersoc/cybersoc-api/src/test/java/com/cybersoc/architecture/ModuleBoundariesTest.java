package com.cybersoc.architecture;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static org.assertj.core.api.Assertions.assertThat;

import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.Dependency;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.library.dependencies.SlicesRuleDefinition;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/**
 * The module boundaries of the monolith (documentation/MICROSERVICES_AUDIT.md). ALLOWED is a ratchet: a new dependency
 * between modules fails the build, and so does an entry that is no longer needed. Remove entries; add one only as a
 * deliberate decision.
 */
class ModuleBoundariesTest {

    private static final String ROOT = "com.cybersoc.";
    /** Technical packages every module may use; they must not know the business modules (tested below). */
    private static final Set<String> SHARED = Set.of("common", "config", "security");

    private static final Map<String, Set<String>> ALLOWED = Map.ofEntries(
            Map.entry("admin", Set.of("audit", "auth", "tenant", "user")),
            Map.entry("alert", Set.of("audit", "user")),
            Map.entry("asset", Set.of("alert", "audit")),
            Map.entry("auth", Set.of("audit", "tenant", "user")),
            Map.entry("detection", Set.of("alert", "attack", "audit", "telemetry", "tenant")),
            Map.entry("exposure", Set.of("asset", "audit", "user")),
            Map.entry("hunting", Set.of("alert", "attack", "audit", "detection", "investigation", "telemetry")),
            Map.entry("incident", Set.of("alert", "audit", "user")),
            Map.entry("integration", Set.of("alert", "audit", "telemetry", "tenant")),
            Map.entry("intel", Set.of("alert", "audit", "tenant")),
            Map.entry("investigation", Set.of("alert", "audit", "incident", "intel", "user")),
            Map.entry("playbook", Set.of("alert", "audit", "integration", "tenant")),
            Map.entry("report", Set.of("audit", "tenant", "user")),
            Map.entry("telemetry", Set.of("audit")),
            Map.entry("user", Set.of("accesscontrol")));

    /** Repositories used outside their module: all inside the future Identity service. */
    private static final Set<String> FOREIGN_REPOSITORIES = Set.of(
            "admin -> auth.RefreshSessionRepository", "admin -> user.UserRepository", "auth -> user.UserRepository");

    private static final JavaClasses CLASSES = new ClassFileImporter()
            .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS).importPackages("com.cybersoc");

    private static final DescribedPredicate<JavaClass> IN_SHARED =
            DescribedPredicate.describe("shared packages", c -> SHARED.contains(module(c)));

    private static String module(JavaClass c) {
        String name = c.getPackageName();
        if (!name.startsWith(ROOT)) {
            return "";
        }
        String rest = name.substring(ROOT.length());
        return rest.contains(".") ? rest.substring(0, rest.indexOf('.')) : rest;
    }

    @Test
    void modulesOnlyUseTheModulesTheyAreAllowedTo() {
        Map<String, Set<String>> actual = new TreeMap<>();
        for (JavaClass c : CLASSES) {
            for (Dependency d : c.getDirectDependenciesFromSelf()) {
                String from = module(c);
                String to = module(d.getTargetClass());
                if (!from.isEmpty() && !to.isEmpty() && !from.equals(to) && !SHARED.contains(from) && !SHARED.contains(to)) {
                    actual.computeIfAbsent(from, k -> new TreeSet<>()).add(to);
                }
            }
        }
        Map<String, Set<String>> allowed = new TreeMap<>();
        ALLOWED.forEach((k, v) -> allowed.put(k, new TreeSet<>(v)));
        assertThat(actual).isEqualTo(allowed);
    }

    @Test
    void thereAreNoCyclesBetweenBusinessModules() {
        SlicesRuleDefinition.slices().matching("com.cybersoc.(*)..").should().beFreeOfCycles()
                .ignoreDependency(IN_SHARED, DescribedPredicate.alwaysTrue())
                .ignoreDependency(DescribedPredicate.alwaysTrue(), IN_SHARED)
                .check(CLASSES);
    }

    @Test
    void sharedPackagesDoNotKnowTheBusinessModules() {
        Set<String> violations = new TreeSet<>();
        for (JavaClass c : CLASSES) {
            if (SHARED.contains(module(c))) {
                c.getDirectDependenciesFromSelf().stream().map(d -> module(d.getTargetClass()))
                        .filter(m -> !m.isEmpty() && !SHARED.contains(m))
                        .forEach(m -> violations.add(c.getName() + " -> " + m));
            }
        }
        assertThat(violations).isEmpty();
    }

    @Test
    void repositoriesStayInsideTheirModule() {
        Set<String> foreign = new TreeSet<>();
        for (JavaClass c : CLASSES) {
            for (Dependency d : c.getDirectDependenciesFromSelf()) {
                JavaClass target = d.getTargetClass();
                if (target.getSimpleName().endsWith("Repository") && !module(target).isEmpty()
                        && !module(target).equals(module(c))) {
                    foreign.add(module(c) + " -> " + module(target) + "." + target.getSimpleName());
                }
            }
        }
        assertThat(foreign).isEqualTo(new TreeSet<>(FOREIGN_REPOSITORIES));
    }

    /** The first module to be extracted: nothing may start to depend on it. */
    @Test
    void nothingDependsOnTheLeafModules() {
        for (String leaf : Set.of("playbook", "report", "dashboard", "exposure", "hunting", "admin")) {
            noClasses().that().resideOutsideOfPackage(ROOT + leaf + "..")
                    .should().dependOnClassesThat().resideInAPackage(ROOT + leaf + "..").check(CLASSES);
        }
    }

    /** Calls to the outside go through ExternalCalls (no transaction, time limit); legacy playbook execution is the exception. */
    @Test
    void onlyKnownClassesCallConnectorsAndProviders() {
        Set<String> callers = new TreeSet<>();
        for (JavaClass c : CLASSES) {
            c.getMethodCallsFromSelf().stream()
                    .filter(call -> (call.getTargetOwner().getSimpleName().equals("Connector")
                            && Set.of("execute", "checkHealth", "outcomeOf").contains(call.getName()))
                            || (call.getTargetOwner().getSimpleName().equals("EnrichmentProvider") && call.getName().equals("lookup")))
                    .forEach(call -> callers.add(c.getSimpleName()));
        }
        callers.remove("Connector"); // its default method
        assertThat(callers).containsExactlyInAnyOrder("ConnectorGateway", "IntegrationService", "IndicatorService");
    }

    @Test
    void controllersDoNotTalkToTheDatabase() {
        noClasses().that().haveSimpleNameEndingWith("Controller").should().dependOnClassesThat()
                .resideInAnyPackage("jakarta.persistence..", "org.springframework.jdbc..", "java.sql..").check(CLASSES);
    }
}
