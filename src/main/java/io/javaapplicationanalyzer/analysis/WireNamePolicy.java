package io.javaapplicationanalyzer.analysis;

/** Shared conservative policy for source-derived identifiers. */
final class WireNamePolicy {
    private WireNamePolicy(){}
    static boolean safe(String name){return !name.matches("(?is).*(?:https?://|[0-9]{7,}|[A-Za-z0-9+/=_-]{40,}|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}).*");}
}
