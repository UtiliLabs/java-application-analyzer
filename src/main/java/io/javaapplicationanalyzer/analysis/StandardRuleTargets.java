package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.Tree;
import io.javaapplicationanalyzer.model.*;
import java.util.*;

/**
 * Independently enumerated standard Java declaration targets. Discovery does
 * not examine the argument value, issue severity, policy or findings.
 * Evaluators receive a frozen target and only the argument evidence they need.
 */
final class StandardRuleTargets {
    private static final Map<String,String> FACTORIES;
    private static final Map<String,String> CONSTRUCTORS;
    static {
        Map<String,String> f=new LinkedHashMap<>();
        f.put("java.security.MessageDigest","WEAK_DIGEST");
        f.put("javax.crypto.Cipher","WEAK_CIPHER");
        f.put("javax.net.ssl.SSLContext","TLS_LEGACY_PROTOCOL");
        FACTORIES=Collections.unmodifiableMap(f);
        Map<String,String> c=new LinkedHashMap<>();
        c.put("java.util.Random","RANDOM_WEAK");
        c.put("java.net.URL","HTTP_CLEAR");
        c.put("java.io.ObjectInputStream","DESERIALIZATION");
        c.put("java.lang.ProcessBuilder","COMMAND_EXEC");
        c.put("javax.crypto.spec.SecretKeySpec","CRYPTO_FIXED_KEY");
        c.put("javax.crypto.spec.IvParameterSpec","CRYPTO_FIXED_IV");
        c.put("javax.crypto.spec.GCMParameterSpec","CRYPTO_FIXED_IV");
        for(String type:Arrays.asList("java.io.FileInputStream","java.io.FileOutputStream","java.io.RandomAccessFile"))c.put(type,"RESOURCE_LEAK");
        CONSTRUCTORS=Collections.unmodifiableMap(c);
    }
    static final class Target {
        final String rule,symbol,ordinal,evidence,owner;
        final boolean algorithm;
        Target(String rule,String symbol,String ordinal,String evidence,String owner,boolean algorithm){
            this.rule=rule;this.symbol=symbol;this.ordinal=ordinal;this.evidence=evidence;this.owner=owner;this.algorithm=algorithm;
        }
        String id(){return StableId.of("RULE_SITE",rule,symbol,ordinal);}
        RuleSiteFact site(RuleSiteFact.State state){return new RuleSiteFact(rule,symbol,ordinal,evidence,state);}
    }
    static final class AlgorithmEvaluation {
        final boolean weak,observed,supportedArity;
        AlgorithmEvaluation(boolean weak,boolean observed,boolean supportedArity){this.weak=weak;this.observed=observed;this.supportedArity=supportedArity;}
        boolean resolved(){return supportedArity&&(weak||observed);}
    }
    private final Map<Tree,Target> targets=new IdentityHashMap<>();
    private final Map<String,List<Target>> bySymbol=new HashMap<>();
    private final Map<String,Set<String>> expected=new TreeMap<>();
    private final Set<String> incomplete=new TreeSet<>();
    private final Set<Tree> coveredHttpSyntax=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
    private final Set<Tree> coveredHandlers=Collections.newSetFromMap(new IdentityHashMap<Tree,Boolean>());
    StandardRuleTargets(){reset();}
    void reset(){
        targets.clear();bySymbol.clear();expected.clear();incomplete.clear();coveredHttpSyntax.clear();coveredHandlers.clear();
        for(String rule:FACTORIES.values())expected.put(rule,new TreeSet<>());
        for(String rule:CONSTRUCTORS.values())expected.put(rule,new TreeSet<>());
        expected.put("TLS_HOSTNAME_ACCEPT_ALL",new TreeSet<>());expected.put("TLS_TRUST_EMPTY",new TreeSet<>());
        expected.put("SECRET_HARDCODE",new TreeSet<>());
        expected.put("FILE_UPLOAD",new TreeSet<>());expected.put("XML_EXTERNAL",new TreeSet<>());
        expected.put("CORS_OPEN",new TreeSet<>());expected.put("ERROR_LEAK",new TreeSet<>());
        expected.put(WebDeclarationRules.RATE_LIMIT_RULE,new TreeSet<>());
    }
    static String factory(String owner){return FACTORIES.get(owner);}
    static String constructor(String owner){return CONSTRUCTORS.get(owner);}
    void register(Tree node,Target target){
        Target prior=targets.putIfAbsent(node,target);
        if(prior!=null&&!prior.id().equals(target.id())){incomplete.add(prior.rule);incomplete.add(target.rule);}
        if(prior==null){
            if(!expected.get(target.rule).add(target.id()))incomplete.add(target.rule);
            bySymbol.computeIfAbsent(target.symbol,k->new ArrayList<>()).add(target);
        }
    }
    void coverHandler(Tree annotation){coveredHandlers.add(annotation);}
    boolean coveredHandler(Tree annotation){return coveredHandlers.contains(annotation);}
    void coverHttpSyntax(Collection<? extends Tree> nodes){coveredHttpSyntax.addAll(nodes);}
    boolean coveredHttpSyntax(Tree node){return coveredHttpSyntax.contains(node);}
    Target get(Tree node){return targets.get(node);}
    List<Target> targets(String symbol,String rule){List<Target> result=new ArrayList<>();for(Target target:bySymbol.getOrDefault(symbol,Collections.emptyList()))if(target.rule.equals(rule))result.add(target);return result;}
    void incomplete(String rule){incomplete.add(rule);}
    void unclassifiedFactory(){incomplete.addAll(FACTORIES.values());}
    void unclassifiedCommand(){incomplete.add("COMMAND_EXEC");}
    void unclassifiedConstructor(String name){
        String simple=name.substring(name.lastIndexOf('.')+1);
        for(Map.Entry<String,String> item:CONSTRUCTORS.entrySet())
            if(item.getKey().substring(item.getKey().lastIndexOf('.')+1).equals(simple))incomplete.add(item.getValue());
    }
    void unclassifiedReference(){incomplete.addAll(FACTORIES.values());incomplete.addAll(CONSTRUCTORS.values());incomplete.add("FILE_UPLOAD");incomplete.add("XML_EXTERNAL");}
    Map<String,RuleScopeProof> proofs(boolean inputComplete){
        Map<String,RuleScopeProof> result=new TreeMap<>();
        for(Map.Entry<String,Set<String>> item:expected.entrySet())
            result.put(item.getKey(),new RuleScopeProof(item.getKey(),"SUPPORTED_STANDARD_JAVA_DECLARATIONS",
                    item.getValue(),inputComplete&&!incomplete.contains(item.getKey())));
        return Collections.unmodifiableMap(result);
    }
    static AlgorithmEvaluation algorithm(Target target,String first,int arity){
        String value=first==null?"":first.toUpperCase(Locale.ROOT);
        boolean weak=false,observed=false;
        switch(target.rule){
            case "WEAK_DIGEST":
                weak=Arrays.asList("MD5","SHA-1","SHA1").contains(value);
                observed=Arrays.asList("SHA-256","SHA-384","SHA-512").contains(value);break;
            case "WEAK_CIPHER":
                weak=value.matches("(?:DES|DESEDE|RC4|ARCFOUR)(?:/.*)?")||value.contains("/ECB/")||value.equals("AES");
                observed=value.equals("AES/GCM/NOPADDING");break;
            case "TLS_LEGACY_PROTOCOL":
                weak=first!=null&&first.matches("(?i)SSL|SSLv2|SSLv2Hello|SSLv3|TLSv1(?:\\.0|\\.1)?");
                observed=Arrays.asList("TLSV1.2","TLSV1.3").contains(value);break;
            default:throw new IllegalArgumentException("not an algorithm target");
        }
        boolean supported=arity>=1&&arity<=2;
        return new AlgorithmEvaluation(supported&&weak,supported&&observed,supported);
    }
}
