mod architecture;
mod correctness;
pub(crate) mod literal;
mod performance;
mod rules;
mod security;

#[cfg(test)]
mod tests;

use crate::syntax::{children, field, walk};
use crate::types::{Diagnostic, FileContext};
use tree_sitter::Node;

pub fn check(ctx: &FileContext, root: Node, out: &mut Vec<Diagnostic>) {
    let mut concatenations = performance::Concatenations::default();
    architecture::module_size(ctx, out);
    for node in walk(root) {
        match node.kind() {
            "call" => security::call(ctx, node, out),
            "assignment" => {
                if let Some((targets, value)) = literal::string_assignment(node) {
                    if literal::is_string(ctx, value) {
                        concatenations.record(ctx, node, &targets);
                    }
                    security::secret(ctx, node, &targets, value, out);
                }
            }
            "function_definition" => {
                correctness::mutable_default(ctx, node, out);
                architecture::function(ctx, node, out);
            }
            "assert_statement" => rules::NO_ASSERT_IN_PRODUCTION.emit(ctx, node, out),
            "except_clause" if field(node, "value").is_none() => {
                rules::NO_BARE_EXCEPT.emit(ctx, node, out);
            }
            "return_statement" => correctness::init_return(ctx, node, out),
            "if_statement" | "for_statement" | "while_statement" | "with_statement"
            | "try_statement" => {
                architecture::nesting(ctx, node, out);
            }
            "augmented_assignment" => concatenations.consider(ctx, node),
            "import_from_statement" => performance::star_import(ctx, node, out),
            _ => {}
        }
    }
    concatenations.finish(ctx, out);
}

fn unparenthesized(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(child) = children(node)
            .into_iter()
            .find(|child| child.kind() != "comment")
        else {
            break;
        };
        node = child;
    }
    node
}

fn ancestors(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    std::iter::successors(node.parent(), |parent| parent.parent())
}

fn is_async(node: Node) -> bool {
    node.child(0).is_some_and(|first| first.kind() == "async")
}
