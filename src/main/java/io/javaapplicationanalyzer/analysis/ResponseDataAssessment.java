package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.ReturnTree;
import java.util.*;

/** Per-route semantic assessment of protected response data. It never reads
 * legacy display properties and does not equate an unknown name with safe data. */
final class ResponseDataAssessment {
    private static final Set<String> EXCESS=Collections.unmodifiableSet(new HashSet<>(Arrays.asList("CREDIT","SENSITIVE","UNIQUE")));
    private final Map<ReturnTree,Boolean> returns=new IdentityHashMap<>();
    private final Map<ReturnTree,Boolean> cleartextExcluded=new IdentityHashMap<>();
    private boolean plainPersonal;
    private boolean risk, declarationUnresolved, shapeResolved;
    private static boolean classified(List<PrivacyClassifier.Match> matches,boolean neutral){return matches.isEmpty()?neutral:matches.stream().allMatch(match->match.status.equals("Y"));}
    private void observe(List<PrivacyClassifier.Match> matches,boolean retained){if(retained)for(PrivacyClassifier.Match match:matches)if(match.status.equals("Y")&&EXCESS.contains(match.kind))risk=true;}
    void declaration(List<PrivacyClassifier.Match> matches,boolean neutral){observe(matches,true);if(!classified(matches,neutral))declarationUnresolved=true;}
    void shapeResolved(boolean resolved){shapeResolved=resolved;}
    void origin(ReturnTree at,DataOrigin origin){
        boolean retained=origin.retainsClassification(),neutral=PrivacyClassifier.knownNeutral(origin.path,origin.type);
        observe(origin.privacy,retained);
        plainPersonal|=origin.personalPlaintext();
        cleartextExcluded.merge(at,origin.knownNonPlaintext()||origin.privacy.isEmpty()&&neutral,(a,b)->a&&b);
        returns.merge(at,retained&&classified(origin.privacy,neutral),(a,b)->a&&b);
    }
    void objectField(DataOrigin origin){observe(origin.privacy,origin.retainsClassification());plainPersonal|=origin.personalPlaintext();}
    void literal(ReturnTree at){returns.merge(at,true,(a,b)->a&&b);cleartextExcluded.merge(at,true,(a,b)->a&&b);}
    void excludedIfUnseen(ReturnTree at){returns.putIfAbsent(at,true);cleartextExcluded.putIfAbsent(at,true);}
    void unresolved(ReturnTree at){returns.put(at,false);cleartextExcluded.put(at,false);}
    String cleartext(Collection<ReturnTree> expected,boolean complete){
        if(plainPersonal)return "Y";
        return complete&&expected!=null&&!expected.isEmpty()
                &&expected.stream().allMatch(site->Boolean.TRUE.equals(cleartextExcluded.get(site)))?"N":"U";
    }
    boolean risk(){return risk;}
    boolean complete(Collection<ReturnTree> expected){return shapeResolved&&!declarationUnresolved&&!expected.isEmpty()&&expected.stream().allMatch(site->Boolean.TRUE.equals(returns.get(site)));}
}
