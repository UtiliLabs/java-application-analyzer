package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.SourceFile;
import java.util.*;

/** One independently traced interface invocation and the parameters resolved on
 * every actual visit. No argument value is stored. Missing visits are unknown. */
final class MapperCallAssessment {
    final String namespace,methodKey,module;
    private final SourceFile.Scope sourceScope;
    private Set<String> known;
    MapperCallAssessment(String namespace,String methodKey,String module,SourceFile.Scope sourceScope){this.namespace=namespace;this.methodKey=methodKey;this.module=module;this.sourceScope=sourceScope;}
    void observe(Set<String> parameters){if(known==null)known=new HashSet<>(parameters);else known.retainAll(parameters);}
    boolean covers(Set<String> parameters){return known!=null&&known.containsAll(parameters);}
    boolean matches(String name,SemanticEntry sql){return namespace.equals(name)&&module.equals(sql.sourceModule)&&sourceScope==sql.sourceScope&&(sql.sqlMethodKey.isEmpty()||methodKey.equals(sql.sqlMethodKey));}
}
