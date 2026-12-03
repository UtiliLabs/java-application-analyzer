package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Runtime declaration constraint on a stable local reference. Never uses
 * business origin, display type name or mutable AST text as object identity. */
final class RuntimeReceiverGuard {
    final String binding;
    final Object declaration;
    RuntimeReceiverGuard(String binding,Object declaration){this.binding=Objects.requireNonNull(binding);this.declaration=Objects.requireNonNull(declaration);}
    @Override public boolean equals(Object other){if(!(other instanceof RuntimeReceiverGuard))return false;RuntimeReceiverGuard guard=(RuntimeReceiverGuard)other;return binding.equals(guard.binding)&&declaration==guard.declaration;}
    @Override public int hashCode(){return 31*binding.hashCode()+System.identityHashCode(declaration);}
    /** Capture a reference at its actual evaluation boundary. Later argument
     * evaluation may invalidate the binding but cannot change the already
     * captured receiver's runtime class. */
    static final class Snapshot {
        final String binding;final Object revision,declaration;
        Snapshot(String binding,Object revision,Object declaration){this.binding=binding;this.revision=revision;this.declaration=declaration;}
        String unchanged(FlowPath<?> path){return path!=null&&path.locals.contains(binding)&&path.bindingRevision(binding)==revision?binding:null;}
    }
    static Snapshot capture(FlowPath<?> path,ExpressionTree expression){
        String name=stableBinding(path,expression);
        return name==null?null:new Snapshot(name,path.bindingRevision(name),path.runtimeTypes.get(name));
    }
    static String stableBinding(FlowPath<?> path,ExpressionTree expression){
        if(path==null||expression==null)return null;
        ExpressionTree e=PathValueSemantics.unwrap(expression);
        if(!(e instanceof IdentifierTree))return null;
        String name=((IdentifierTree)e).getName();
        return path.locals.contains(name)&&path.receivers.get(name)!=null&&!RuntimeTypeRelations.primitive(path.receivers.get(name))?name:null;
    }
    boolean apply(FlowPath<?> path){
        if(!path.locals.contains(binding)||path.receivers.get(binding)==null||RuntimeTypeRelations.primitive(path.receivers.get(binding)))return false;
        Object previous=path.runtimeTypes.get(binding);
        if(previous!=null&&previous!=declaration||path.referenceFacts.get(binding)==ReferenceValue.NULL){path.impossible=true;return true;}
        // A local refinement is valid on this path but cannot be exported as
        // a formal-input constraint unless the binding is a stable formal.
        if(!path.stableInputs.contains(binding)&&(previous==null||path.referenceFacts.get(binding)!=ReferenceValue.NON_NULL))path.guardUnproven=true;
        path.runtimeTypes.put(binding,declaration);PathValueSemantics.refineReference(path,binding,false);return true;
    }
}
