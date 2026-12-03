package io.javaapplicationanalyzer.analysis;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Conservative shared check for static route templates, not a general secret detector.
 * Unrecognizable long segments remain unresolved rather than exported. */
final class RouteSafety {
    private RouteSafety() {}
    private static final Pattern FORBIDDEN=Pattern.compile("(?is).*(?:https?://|[0-9]{7,}|[\\p{Cntrl}?#%\\\\]|password=|token=|secret=|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}).*");
    private static final Pattern RUN=Pattern.compile("[A-Za-z0-9_+=-]{32,}");
    private static final Pattern WIRE_RUN=Pattern.compile("[A-Za-z0-9+/=_-]{40,}");
    private static final Pattern CREDENTIAL=Pattern.compile("(?i)(?:password|passwd|secret|token|credential|apikey|api-key|accesskey|privatekey|bearer|authorization)");
    private static final Pattern KNOWN_TOKEN=Pattern.compile("(?:AKIA|ASIA)[A-Z0-9]{16}|(?:gh[pousr]_|github_pat_|sk_live_|sk_test_)[A-Za-z0-9_-]+|eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+");
    static boolean safe(String value,int limit){
        if(value==null||value.length()>limit||FORBIDDEN.matcher(value).matches()||KNOWN_TOKEN.matcher(value).find()||value.contains("${")||value.contains("#{"))return false;
        Matcher runs=RUN.matcher(value);
        while(runs.find())if(!wordName(runs.group()))return false;
        // The old wire guard also matched slash-separated opaque strings. Only a long
        // demonstrably segmented name may justify an exception; do not allow arbitrary
        // splitting of a token with '/'. All accompanying segments remain bounded.
        Matcher wire=WIRE_RUN.matcher(value);
        while(wire.find()){
            boolean longName=false;
            for(String segment:wire.group().split("/",-1)){
                if(segment.length()>=32){if(!wordName(segment))return false;longName=true;}
                else if(segment.length()>16&&!wordName(segment))return false;
                if(segment.indexOf('=')>=0||segment.indexOf('+')>=0)return false;
            }
            if(!longName)return false;
        }
        return true;
    }
    static boolean safeFeignSegments(String value){
        Matcher segments=Pattern.compile("[A-Za-z0-9_-]{25,}").matcher(value);
        while(segments.find())if(!wordName(segments.group()))return false;
        return true;
    }
    private static boolean wordName(String run){
        if(!run.matches("[A-Za-z_-]+")||CREDENTIAL.matcher(run).find())return false;
        String[] words=run.replaceAll("([a-z])([A-Z])","$1 $2").split("[ _-]+",-1);
        if(words.length<4)return false;
        for(String word:words)if(!word.matches("[A-Z]?[a-z]{2,15}"))return false;
        return true;
    }
}
