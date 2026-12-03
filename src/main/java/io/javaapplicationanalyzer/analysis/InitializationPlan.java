package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import java.util.*;

/** Declaration-owned instance initialization plan. Initializer statements use
 * the same syntax/control/value pipeline as ordinary method bodies. */
final class InitializationPlan {
    private InitializationPlan(){}
    static MethodTree of(JavaDeclarationIndex.Type owner){
        List<StatementTree> statements=new ArrayList<>();
        for(Tree member:owner.c.getMembers()){
            if(member instanceof BlockTree&&!((BlockTree)member).isStatic())statements.add((BlockTree)member);
            if(member instanceof VariableTree){VariableTree field=(VariableTree)member;
                if(!field.getModifiers().getFlags().contains(Modifier.STATIC)&&!field.isRecordComponent()&&field.getInitializer()!=null)
                    statements.add(new InitStatement(field));
            }
        }
        return new InitMethod(owner.c,statements);
    }
    private abstract static class Node implements Tree {
        final Tree source;final Kind kind;final List<Tree> children;
        Node(Tree source,Kind kind,List<? extends Tree> children){this.source=source;this.kind=kind;this.children=Collections.unmodifiableList(new ArrayList<>(children));}
        public Kind getKind(){return kind;}public List<Tree> children(){return children;}public long offset(){return source.offset();}public long line(){return source.line();}public String doc(){return "";}
    }
    private static final class This extends Node implements IdentifierTree {
        This(Tree field){super(field,Kind.IDENTIFIER,Collections.emptyList());}public String getName(){return "this";}public String toString(){return "this";}
    }
    private static final class Field extends Node implements MemberSelectTree {
        final VariableTree field;final ExpressionTree receiver;
        Field(VariableTree field){this(field,new This(field));}private Field(VariableTree field,ExpressionTree receiver){super(field,Kind.MEMBER_SELECT,Collections.singletonList(receiver));this.field=field;this.receiver=receiver;}
        public ExpressionTree getExpression(){return receiver;}public String getIdentifier(){return field.getName();}public String toString(){return "this."+field.getName();}
    }
    private static final class InitAssignment extends Node implements AssignmentTree {
        final VariableTree field;final Field target;
        InitAssignment(VariableTree field){this(field,new Field(field));}private InitAssignment(VariableTree field,Field target){super(field,Kind.ASSIGNMENT,Arrays.asList(target,field.getInitializer()));this.field=field;this.target=target;}
        public ExpressionTree getVariable(){return target;}public ExpressionTree getExpression(){return field.getInitializer();}
    }
    private static final class InitStatement extends Node implements ExpressionStatementTree {
        final AssignmentTree assignment;
        InitStatement(VariableTree field){this(field,new InitAssignment(field));}private InitStatement(VariableTree field,AssignmentTree assignment){super(field,Kind.EXPRESSION_STATEMENT,Collections.singletonList(assignment));this.assignment=assignment;}
        public ExpressionTree getExpression(){return assignment;}
    }
    private static final class InitBlock extends Node implements BlockTree {
        final List<StatementTree> statements;
        InitBlock(Tree source,List<StatementTree> statements){super(source,Kind.BLOCK,statements);this.statements=Collections.unmodifiableList(new ArrayList<>(statements));}
        public List<StatementTree> getStatements(){return statements;}public boolean isStatic(){return false;}
    }
    private static final class EmptyModifiers extends Node implements ModifiersTree {
        EmptyModifiers(Tree source){super(source,Kind.MODIFIERS,Collections.emptyList());}
        public Set<Modifier> getFlags(){return Collections.emptySet();}public List<AnnotationTree> getAnnotations(){return Collections.emptyList();}
    }
    private static final class InitMethod extends Node implements MethodTree {
        final BlockTree body;final ModifiersTree modifiers;
        InitMethod(Tree source,List<StatementTree> statements){this(source,new InitBlock(source,statements));}
        private InitMethod(Tree source,BlockTree body){super(source,Kind.METHOD,Collections.singletonList(body));this.body=body;modifiers=new EmptyModifiers(source);}
        public boolean isCompactConstructor(){return false;}public ModifiersTree getModifiers(){return modifiers;}public String getName(){return "<instance-init>";}public Tree getReturnType(){return null;}public List<TypeParameterTree> getTypeParameters(){return Collections.emptyList();}public List<VariableTree> getParameters(){return Collections.emptyList();}public List<ExpressionTree> getThrows(){return Collections.emptyList();}public BlockTree getBody(){return body;}public Tree getDefaultValue(){return null;}
    }
}
