//! This module provides[`DYTerm`]sas well as iterators over them.

use std::cell::{Ref, RefCell, RefMut};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fmt::Debug;
use std::hash::Hash;
use std::marker::PhantomData;
use std::ops::Deref;
use std::rc::Rc;

use itertools::Itertools;
use serde::{Deserialize, Serialize};

use super::atoms::{Function, Variable};
use crate::algebra::bitstrings::{replace_payloads, EvalTree, PayloadMetadata, Payloads};
use crate::algebra::dynamic_function::TypeShape;
use crate::algebra::error::FnError;
use crate::error::Error;
use crate::fuzzer::stats_stage::{
    ALL_TERM_EVAL, ALL_TERM_EVAL_SUCCESS, EVAL_ERR_CODEC, EVAL_ERR_FN_CODEC, EVAL_ERR_FN_CRYPTO,
    EVAL_ERR_FN_MALFORMED, EVAL_ERR_FN_UNKNOWN, EVAL_ERR_TERM, EVAL_ERR_TERMBUG,
};
use crate::protocol::{EvaluatedTerm, ProtocolBehavior, ProtocolTypes};
use crate::trace::{Query, TraceContext};

const SIZE_LEAF: usize = 1;
const BITSTRING_NAME: &str = "BITSTRING_";

pub type ConcreteMessage = Vec<u8>;

/// A first-order term: either a [`Variable`] or an application of an [`Function`].
///
/// We cannot derive [`Eq`] because the [`Query`] carried by a [`DYTerm::Deconstructor`] only
/// requires its [`Matcher`](crate::algebra::Matcher) to be [`PartialEq`] (and not [`Eq`]). We thus
/// derive [`PartialEq`] and provide [`Eq`] as a marker implementation, like [`Variable`] and
/// [`Function`] do.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Hash)]
#[serde(bound = "PT: ProtocolTypes")]
pub enum DYTerm<PT: ProtocolTypes> {
    /// A concrete but unspecified `Term` (e.g. `x`, `y`).
    /// See [`Variable`] for more information.
    Variable(Variable<PT>),
    /// An [`Function`] applied to zero or more `Term`s (e.g. (`f(x, y)`, `g()`).
    ///
    /// A `Term` that is an application of an [`Function`] with arity 0 applied to 0 `Term`s can be
    /// considered a constant.
    Application(Function<PT>, Vec<Term<PT>>),

    /// Extract a sub-value out of a *concretized* term.
    ///
    /// The inner [`Term`] is the source: it is evaluated into a concrete value, out of which a
    /// sub-value of the given [`TypeShape`] (the deconstructor's result type) is extracted using
    /// the [`Query`]. This is the symmetric operation of a constructor
    /// [`DYTerm::Application`].
    Deconstructor(TypeShape<PT>, Box<Term<PT>>, Query<PT::Matcher>),

    /// A flat list of `Term`s, all of the same type, evaluating to the `Vec<T>` given by the
    /// [`TypeShape`].
    ///
    /// The type is carried by the node rather than read off the elements: an empty list has none,
    /// and the type is what a mutation matches against. It must be a list type registered with
    /// [`crate::define_list_types!`], whose element type every element must have — build the node
    /// through [`Self::list`] to have both checked.
    List(TypeShape<PT>, Vec<Term<PT>>),
}

impl<PT: ProtocolTypes> DYTerm<PT> {
    /// Builds a list of type `typ` (a registered `Vec<T>`) out of `elements`, checking that every
    /// element is a term of type `T`.
    pub fn list(typ: TypeShape<PT>, elements: Vec<Term<PT>>) -> Result<Self, Error> {
        let signature = PT::signature();
        let element_type = signature.list_element_type(&typ).ok_or_else(|| {
            Error::Term(format!(
                "[DYTerm::list] {} is not a registered list type; see define_list_types!",
                typ.name
            ))
        })?;

        for (index, element) in elements.iter().enumerate() {
            if element.get_type_shape() != *element_type {
                return Err(Error::Term(format!(
                    "[DYTerm::list] Element #{index} of a list of {} has type {} instead of {}",
                    typ.name,
                    element.get_type_shape().name,
                    element_type.name,
                )));
            }
        }

        Ok(Self::List(typ, elements))
    }

    /// Copies this node only: its sub-terms stay shared with the original (unlike [`Clone`], which
    /// copies them too).
    fn shallow_clone(&self) -> Self {
        let share = |terms: &[Term<PT>]| terms.iter().map(Term::share).collect();
        match self {
            Self::Variable(variable) => Self::Variable(variable.clone()),
            Self::Application(func, args) => Self::Application(func.clone(), share(args)),
            Self::List(typ, elements) => Self::List(typ.clone(), share(elements)),
            Self::Deconstructor(typ, inner, query) => {
                Self::Deconstructor(typ.clone(), Box::new(inner.share()), query.clone())
            }
        }
    }
}

/// The element type of the list type `list`, as registered by [`crate::define_list_types!`].
///
/// Used by the [`crate::term!`] macro to type the elements of a `[t1, t2, ...]` list out of the
/// enclosing function's argument type; panics when `list` is not a registered list type, which is
/// a mistake in the recipe rather than a runtime condition.
#[must_use]
pub fn element_type_of<PT: ProtocolTypes>(list: &TypeShape<PT>) -> TypeShape<PT> {
    PT::signature()
        .list_element_type(list)
        .unwrap_or_else(|| {
            panic!(
                "[term!] {} is not a registered list type; see define_list_types!",
                list.name
            )
        })
        .clone()
}

impl<PT: ProtocolTypes> Eq for DYTerm<PT> {}

impl<PT: ProtocolTypes> fmt::Display for DYTerm<PT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", display_term_at_depth(self, 0, false, false, None))
    }
}

pub trait TermDAG<PT: ProtocolTypes> {
    fn size(&self) -> usize;
    /// Panics if the term is not a DAG, i.e. if a node is reachable from itself.
    fn assert_dag(&self);
    /// Whether `child` is a sub-term of `self`,
    /// used to prevent creating cycles when mutating
    fn has_child(&self, child: &Self) -> bool;
    fn is_shared(&self) -> bool;
    /// Shallowly copies the shared nodes from `self` to the sub-term at `path` (both included), so
    /// that changing that node in place only changes this occurrence.
    fn unshare(&mut self, path: &[usize]) -> Result<(), Error>;
}

pub trait TermTree<PT: ProtocolTypes> {
    fn size(&self) -> usize;
}

/// Trait for data we can treat as terms (either `DYTerm` or Term)
pub trait TermType<PT: ProtocolTypes>:
    fmt::Display + fmt::Debug + Clone + TermDAG<PT> + TermTree<PT>
{
    fn resistant_id(&self) -> u32;
    fn is_leaf(&self) -> bool;
    fn get_type_shape(&self) -> TypeShape<PT>;
    fn name(&self) -> &'static str;
    /// Writes the node of `other` (its sub-terms shared) into the node of `self`, for all its
    /// occurrences; fails on a cycle. `other` must not share nodes with another trace or the zoo.
    fn mutate(&mut self, other: Self) -> Result<(), Error>;
    fn display_at_depth(&self, depth: usize) -> String;
    fn is_symbolic(&self) -> bool;
    fn make_symbolic(&mut self); // remove all payloads
    fn get(&self, path: &[usize]) -> Result<TermRef<'_, PT>, Error>;

    /// Evaluate terms into `ConcreteMessage` and `EvaluatedTerm` (considering Payloads or not
    /// depending on `with_payloads`) With `with_payloads, the returned `EvaluatedTerm` is
    /// without payload replacements; use the `ConcreteMessage` instead.
    fn evaluate_config<PB: ProtocolBehavior<ProtocolTypes = PT>>(
        &self,
        context: &TraceContext<PB>,
        with_payloads: bool,
    ) -> Result<(ConcreteMessage, Box<dyn EvaluatedTerm<PT>>), Error>;

    /// Wrap `evaluate_config` with error stats and logging handling
    fn evaluate_config_wrap<PB: ProtocolBehavior<ProtocolTypes = PT>>(
        &self,
        context: &TraceContext<PB>,
        with_payloads: bool,
    ) -> Result<(ConcreteMessage, Box<dyn EvaluatedTerm<PT>>), Error> {
        ALL_TERM_EVAL.increment();
        match self.evaluate_config(context, with_payloads) {
            Ok(cm) => {
                ALL_TERM_EVAL_SUCCESS.increment();
                Ok(cm)
            }
            Err(e) => {
                match &e {
                    Error::Fn(FnError::Crypto(..)) => {
                        log::debug!("[evaluate_config_wrap]  FnError::Crypto Error on\n{}\n[==>] Causes: {:?}", &self, &e);
                        EVAL_ERR_FN_CRYPTO.increment();
                    }
                    Error::Fn(FnError::Malformed(..)) => {
                        log::debug!("[evaluate_config_wrap]  FnError::Malformed Error on\n{}\n[==>] Causes: {:?}", &self, &e);
                        EVAL_ERR_FN_MALFORMED.increment();
                    }
                    Error::Fn(FnError::Unknown(_fne)) => {
                        log::warn!("[evaluate_config_wrap]  FnError::Unknown Error on\n{}\n[==>] Causes: {:?}", &self, &e);
                        EVAL_ERR_FN_UNKNOWN.increment();
                    }
                    Error::Fn(FnError::Codec(_fne)) => {
                        log::warn!("[evaluate_config_wrap]  FnError::Codec Error on\n{}\n[==>] Causes: {:?}", &self, &e);
                        EVAL_ERR_FN_CODEC.increment();
                    }
                    Error::Term(te) => {
                        log::debug!("[evaluate_config_wrap] Term Error {}", te);
                        EVAL_ERR_TERM.increment();
                    }
                    Error::Codec(te) => {
                        log::debug!("[evaluate_config_wrap] Codec Error {}", te);
                        EVAL_ERR_CODEC.increment();
                    }
                    Error::TermBug(_) => {
                        log::error!(
                            "[evaluate_config_wrap] TermBug Error on\n{}\n[==>] Causes: {:?}",
                            &self,
                            &e
                        );
                        EVAL_ERR_TERMBUG.increment();
                        #[cfg(any(debug_assertions, feature = "debug"))]
                        {
                            // we panic in debug or test mode
                            panic!("[evaluate_config_wrap] Panic! {}", e);
                        }
                    }
                    _ => {
                        panic!("[evaluate] downcast error failed! {e:?}");
                    }
                };
                Err(e)
            }
        }
    }

    /// Evaluate terms into `ConcreteMessage` (considering Payloads)
    fn evaluate<PB: ProtocolBehavior<ProtocolTypes = PT>>(
        &self,
        ctx: &TraceContext<PB>,
    ) -> Result<ConcreteMessage, Error> {
        Ok(self
            .evaluate_config_wrap(ctx, ctx.config_trace.with_bit_level)?
            .0)
    }

    /// Evaluate terms into `ConcreteMessage` considering all sub-terms as symbolic (even those with
    /// Payloads)
    fn evaluate_symbolic<PB: ProtocolBehavior<ProtocolTypes = PT>>(
        &self,
        ctx: &TraceContext<PB>,
    ) -> Result<ConcreteMessage, Error> {
        Ok(self.evaluate_config_wrap(ctx, false)?.0)
    }

    /// Evaluate terms into `EvaluatedTerm`  considering all sub-terms as symbolic (even those with
    /// Payloads)
    fn evaluate_dy<PB: ProtocolBehavior<ProtocolTypes = PT>>(
        &self,
        ctx: &TraceContext<PB>,
    ) -> Result<Box<dyn EvaluatedTerm<PT>>, Error> {
        Ok(self.evaluate_config_wrap(ctx, false)?.1)
    }
}

pub trait Subterms<PT: ProtocolTypes, T>
where
    T: TermType<PT>,
{
    fn find_subterm_same_shape(&self, term: &T) -> Option<&T>;

    fn find_subterm<P: Fn(&&T) -> bool + Copy>(&self, filter: P) -> Option<&T>;

    fn filter_grand_subterms<P: Fn(&T, &T) -> bool + Copy>(
        &self,
        predicate: P,
    ) -> Vec<((usize, &T), TermRef<'_, PT>)>;
}

/// `tlspuffin::term::op_impl::op_protocol_version` -> `op_protocol_version`
/// `alloc::Vec<rustls::msgs::handshake::ServerExtension>` ->
/// `Vec<rustls::msgs::handshake::ServerExtension>`
pub(crate) fn remove_prefix(str: &str) -> String {
    let split: Option<(&str, &str)> = str.split('<').collect_tuple();

    if let Some((non_generic, generic)) = split {
        let generic = &generic[0..generic.len() - 1];

        if let Some(pos) = non_generic.rfind("::") {
            non_generic[pos + 2..].to_string() + "<" + &remove_prefix(generic) + ">"
        } else {
            non_generic.to_string() + "<" + &remove_prefix(generic) + ">"
        }
    } else if let Some(pos) = str.rfind("::") {
        str[pos + 2..].to_string()
    } else {
        str.to_string()
    }
}

pub(crate) fn remove_fn_prefix(str: &str) -> String {
    str.replace("fn_", "")
}

/// What a [`Term`] points to: a [`DYTerm`] and its optional [`Payloads`], shared by all its
/// occurrences.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(bound = "PT: ProtocolTypes")]
pub struct TermNode<PT: ProtocolTypes> {
    pub term: DYTerm<PT>, // initial DY term
    pub payloads: Option<Payloads>, /* None until make_message mutation is used and fill this
                           * with term.evaluate() */
}

/// `Term`s are `DYTerm`s equipped with optional `Payloads` when they no longer are treated as
/// symbolic terms.
///
/// A `Term` is a handle on a shared [`TermNode`]: terms form a DAG, stored, serialized and
/// evaluated once per node. Nodes must not be shared outside of their trace.
pub struct Term<PT: ProtocolTypes> {
    node: Rc<RefCell<TermNode<PT>>>,
}

impl<PT: ProtocolTypes> PartialEq for Term<PT> {
    fn eq(&self, other: &Self) -> bool {
        self.is_shared_with(other) || *self.node.borrow() == *other.node.borrow()
    }
}

impl<PT: ProtocolTypes> Eq for Term<PT> {}

impl<PT: ProtocolTypes> Hash for Term<PT> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.node.borrow().hash(state);
    }
}

/// Read-only view of a sub-term while its term is borrowed; cannot become a handle (`.clone()`
/// copies).
pub struct TermRef<'a, PT: ProtocolTypes> {
    view: Term<PT>,
    _borrow: PhantomData<&'a Term<PT>>,
}

impl<'a, PT: ProtocolTypes> TermRef<'a, PT> {
    /// A view of `term`, which must be reachable from a term borrowed for `'a`.
    pub(crate) fn new(term: &Term<PT>) -> Self {
        Self {
            view: term.share(),
            _borrow: PhantomData,
        }
    }

    /// The sub-term at `path`, viewed for as long as this view (see [`TermType::get`]).
    pub fn get(&self, path: &[usize]) -> Result<TermRef<'a, PT>, Error> {
        let view = self.view.get(path)?;
        Ok(TermRef::new(&view))
    }

    /// The `index`-th strict sub-term (argument, element or source), if any.
    #[must_use]
    pub fn child(&self, index: usize) -> Option<TermRef<'a, PT>> {
        match &*self.view.term() {
            DYTerm::Application(_, args) | DYTerm::List(_, args) => {
                args.get(index).map(TermRef::new)
            }
            DYTerm::Deconstructor(_, inner, _) => (index == 0).then(|| TermRef::new(inner)),
            DYTerm::Variable(_) => None,
        }
    }
}

/// Mutable access to a sub-term, changed in place for all its occurrences; unlike a `&mut Term`, no
/// handle can be moved out of the term.
pub struct TermMut<'a, PT: ProtocolTypes> {
    target: Term<PT>,
    slot: Slot<'a, PT>,
}

/// Where the sub-term of a [`TermMut`] is.
enum Slot<'a, PT: ProtocolTypes> {
    Root(&'a mut Term<PT>),
    Child {
        parent: Term<PT>,
        index: usize,
        _borrow: PhantomData<&'a mut Term<PT>>,
    },
}

impl<PT: ProtocolTypes> Deref for TermMut<'_, PT> {
    type Target = Term<PT>;

    fn deref(&self) -> &Term<PT> {
        &self.target
    }
}

impl<PT: ProtocolTypes> fmt::Display for TermMut<'_, PT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.target, f)
    }
}

impl<PT: ProtocolTypes> Debug for TermMut<'_, PT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Debug::fmt(&self.target, f)
    }
}

impl<'a, PT: ProtocolTypes> TermMut<'a, PT> {
    /// The sub-term of `root` at `path`, if any.
    pub(crate) fn at_path(root: &'a mut Term<PT>, path: &[usize]) -> Option<Self> {
        let Some((&index, above)) = path.split_last() else {
            return Some(Self {
                target: root.share(),
                slot: Slot::Root(root),
            });
        };
        let parent = root.get(above).ok()?.view.share();
        let target = parent.child_handle(index)?;
        Some(Self {
            target,
            slot: Slot::Child {
                parent,
                index,
                _borrow: PhantomData,
            },
        })
    }

    /// Repoints the place of the sub-term to `term` (all occurrences of the parent); fails on a
    /// cycle. `term` must not share nodes with another trace.
    pub(crate) fn replace(&mut self, term: Term<PT>) -> Result<(), Error> {
        match &mut self.slot {
            Slot::Root(root) => **root = term.share(),
            Slot::Child { parent, index, .. } => {
                if term.has_child(parent) {
                    return Err(Error::Term(format!(
                        "[replace] putting\n{term}\nin\n{parent}\nwould create a cycle"
                    )));
                }
                let mut node = parent.node.try_borrow_mut().map_err(|_| {
                    Error::TermBug(format!("[replace] the node of {parent} is being read"))
                })?;
                match &mut node.term {
                    DYTerm::Application(_, args) | DYTerm::List(_, args) => {
                        args[*index] = term.share();
                    }
                    DYTerm::Deconstructor(_, inner, _) => **inner = term.share(),
                    DYTerm::Variable(_) => unreachable!("a variable has no sub-term"),
                }
            }
        }
        self.target = term;
        Ok(())
    }

    /// See [`TermType::mutate`]: changes every occurrence of the node.
    pub fn mutate(&mut self, other: Term<PT>) -> Result<(), Error> {
        self.target.mutate(other)
    }

    /// The payloads of the node, changed in place.
    pub fn payloads_mut(&mut self) -> RefMut<'_, Option<Payloads>> {
        RefMut::map(self.target.node.borrow_mut(), |node| &mut node.payloads)
    }

    /// The [`DYTerm`] of the node, changed in place: put in it only existing or fresh sub-terms.
    pub(crate) fn dy_mut(&mut self) -> RefMut<'_, DYTerm<PT>> {
        RefMut::map(self.target.node.borrow_mut(), |node| &mut node.term)
    }

    /// See [`Term::insert_element`], in place.
    pub fn insert_element(&mut self, index: usize, element: Term<PT>) -> Result<(), Error> {
        if element.has_child(&self.target) {
            return Err(Error::Term(format!(
                "[insert_element] inserting\n{element}\nin\n{}\nwould create a cycle",
                self.target
            )));
        }
        insert_list_element(&mut self.dy_mut(), index, element)
    }

    /// See [`Term::push_element`], in place.
    pub fn push_element(&mut self, element: Term<PT>) -> Result<(), Error> {
        let index = match &*self.target.term() {
            DYTerm::List(_, elements) => elements.len(),
            _ => 0, // `insert_element` rejects a non-list
        };
        self.insert_element(index, element)
    }

    /// See [`Term::make_payload`], in place.
    pub fn make_payload<PB>(&mut self, ctx: &TraceContext<PB>) -> Result<(), Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        let eval_0 = self.target.evaluate_symbolic(ctx)?;
        self.add_payload(eval_0);
        Ok(())
    }

    /// See [`Term::add_payload`], in place.
    pub fn add_payload(&mut self, payload_0: Vec<u8>) {
        self.add_payload_with_new(payload_0.clone(), payload_0, None);
    }

    /// See [`Term::add_payload_with_new`], in place.
    pub fn add_payload_with_new(
        &mut self,
        payload_0: Vec<u8>,
        payload_new: Vec<u8>,
        with_metadata: Option<PayloadMetadata>,
    ) {
        *self.payloads_mut() = Some(new_payloads(payload_0, payload_new, with_metadata));
        self.erase_payloads_subterms(false);
    }

    /// See [`Term::add_payload_readable`], in place.
    pub fn add_payload_readable(&mut self, payload: ConcreteMessage) {
        self.add_payload_with_new(payload.clone(), payload, Some(readable_metadata()));
    }

    /// See [`Term::erase_payloads_subterms`]; the node's own payload is erased in place.
    pub fn erase_payloads_subterms(&mut self, is_subterm: bool) {
        let erase_self = is_subterm && self.target.payloads().is_some();
        if erase_self || self.target.has_payloads_below() {
            self.target.node.borrow_mut().erase_payloads(is_subterm);
        }
    }

    /// See [`TermType::make_symbolic`], in place.
    pub fn make_symbolic(&mut self) {
        self.erase_payloads_subterms(true);
    }
}

/// Inserts `element` at `index` in the [`DYTerm::List`] `dy`, checking it has the list's element
/// type. An `index` past the end appends.
fn insert_list_element<PT: ProtocolTypes>(
    dy: &mut DYTerm<PT>,
    index: usize,
    element: Term<PT>,
) -> Result<(), Error> {
    let DYTerm::List(typ, elements) = dy else {
        return Err(Error::Term(format!(
            "[insert_element] the term of type {} is not a list",
            dy_type(dy).name
        )));
    };
    let element_type = PT::signature().list_element_type(typ).ok_or_else(|| {
        Error::Term(format!(
            "[insert_element] {} is not a registered list type; see define_list_types!",
            typ.name
        ))
    })?;
    if element.get_type_shape() != *element_type {
        return Err(Error::Term(format!(
            "[insert_element] Cannot insert a term of type {} into a list of {}",
            element.get_type_shape().name,
            typ.name
        )));
    }
    elements.insert(index.min(elements.len()), element);
    Ok(())
}

/// The type of the term `dy` is the node of.
fn dy_type<PT: ProtocolTypes>(dy: &DYTerm<PT>) -> TypeShape<PT> {
    match dy {
        DYTerm::Variable(v) => v.typ.clone(),
        DYTerm::Application(function, _) => function.shape().return_type.clone(),
        DYTerm::Deconstructor(typ, _, _) | DYTerm::List(typ, _) => typ.clone(),
    }
}

impl<PT: ProtocolTypes> TermNode<PT> {
    /// Erases the payloads below (copy-on-write), and this node's if `is_subterm`.
    fn erase_payloads(&mut self, is_subterm: bool) {
        if is_subterm {
            self.payloads = None;
        }
        match &mut self.term {
            DYTerm::Variable(_) => {}
            DYTerm::Application(_, args) | DYTerm::List(_, args) => {
                for t in args {
                    t.erase_payloads_subterms(true);
                }
            }
            DYTerm::Deconstructor(_, inner, _) => inner.erase_payloads_subterms(true),
        }
    }
}

/// The payloads of a node starting from `payload_0`, with the mutated `payload_new`.
fn new_payloads(
    payload_0: Vec<u8>,
    payload_new: Vec<u8>,
    with_metadata: Option<PayloadMetadata>,
) -> Payloads {
    Payloads {
        payload_0: payload_0.into(),
        payload: payload_new.into(),
        metadata: with_metadata.unwrap_or_default(),
    }
}

/// The metadata of a payload originated from `ReadMessage`.
fn readable_metadata() -> PayloadMetadata {
    PayloadMetadata {
        readable: true,
        ..PayloadMetadata::default()
    }
}

impl<PT: ProtocolTypes> PartialEq for TermRef<'_, PT> {
    fn eq(&self, other: &Self) -> bool {
        self.view == other.view
    }
}

impl<PT: ProtocolTypes> Eq for TermRef<'_, PT> {}

impl<PT: ProtocolTypes> Hash for TermRef<'_, PT> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.view.hash(state);
    }
}

impl<PT: ProtocolTypes> Deref for TermRef<'_, PT> {
    type Target = Term<PT>;

    fn deref(&self) -> &Term<PT> {
        &self.view
    }
}

impl<PT: ProtocolTypes> fmt::Display for TermRef<'_, PT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.view, f)
    }
}

impl<PT: ProtocolTypes> Debug for TermRef<'_, PT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Debug::fmt(&self.view, f)
    }
}

impl<'a, PT: ProtocolTypes> From<&'a Term<PT>> for TermRef<'a, PT> {
    fn from(term: &'a Term<PT>) -> Self {
        Self::new(term)
    }
}

impl<PT: ProtocolTypes> TermDAG<PT> for Term<PT> {
    /// DAG size of a term, considering non-symbolic terms as atoms
    fn size(&self) -> usize {
        fn dag_size<PT: ProtocolTypes>(term: &Term<PT>, visited: &mut HashSet<usize>) -> usize {
            if !visited.insert(term.node_id()) {
                return 0;
            }
            if term.is_leaf() {
                return SIZE_LEAF;
            }
            match &*term.term() {
                DYTerm::Variable(_) => SIZE_LEAF,
                DYTerm::Application(_, ref subterms) | DYTerm::List(_, ref subterms) => {
                    if !term.is_symbolic() {
                        SIZE_LEAF
                    } else {
                        subterms.iter().map(|x| dag_size(x, visited)).sum::<usize>() + 1
                    }
                }
                DYTerm::Deconstructor(_, ref inner, _) => {
                    if !term.is_symbolic() {
                        SIZE_LEAF
                    } else {
                        dag_size(inner, visited) + 1
                    }
                }
            }
        }
        dag_size(self, &mut HashSet::new())
    }

    fn assert_dag(&self) {
        // `on_path`: the nodes being visited (met again: a cycle); `done`: shared nodes seen once.
        fn visit<PT: ProtocolTypes>(
            term: &Term<PT>,
            on_path: &mut HashSet<usize>,
            done: &mut HashSet<usize>,
        ) {
            let id = term.node_id();
            if done.contains(&id) {
                return;
            }
            assert!(
                on_path.insert(id),
                "[assert_dag] cycle through node {id:#x}"
            );
            term.for_each_child(|child| visit(child, on_path, done));
            on_path.remove(&id);
            done.insert(id);
        }
        visit(self, &mut HashSet::new(), &mut HashSet::new());
    }

    fn has_child(&self, child: &Self) -> bool {
        fn dag_has_child<PT: ProtocolTypes>(
            term: &Term<PT>,
            child: &Term<PT>,
            visited: &mut HashSet<usize>,
        ) -> bool {
            if !visited.insert(term.node_id()) {
                return false;
            }
            if term.node_id() == child.node_id() {
                return true;
            }
            let mut found = false;
            term.for_each_child(|x| found = found || dag_has_child(x, child, visited));
            found
        }
        dag_has_child(self, child, &mut HashSet::new())
    }

    /// Whether the [`TermNode`] of this term is referenced from more than one place.
    fn is_shared(&self) -> bool {
        Rc::strong_count(&self.node) > 1
    }

    fn unshare(&mut self, path: &[usize]) -> Result<(), Error> {
        self.get(path)?; // checked first, not to copy nodes on a wrong path
                         // `node_mut` copies this node if shared; its sub-terms stay shared.
        let node = self.node_mut();
        let Some((&index, rest)) = path.split_first() else {
            return Ok(());
        };
        match &mut node.term {
            DYTerm::Application(_, args) | DYTerm::List(_, args) => args[index].unshare(rest),
            DYTerm::Deconstructor(_, inner, _) => inner.unshare(rest),
            DYTerm::Variable(_) => unreachable!("checked above"),
        }
    }
}

impl<PT: ProtocolTypes> TermTree<PT> for Term<PT> {
    /// tree size of a term, considering non-symbolic terms as atoms
    fn size(&self) -> usize {
        if self.is_leaf() {
            return SIZE_LEAF;
        }
        match &*self.term() {
            DYTerm::Variable(_) => SIZE_LEAF,
            DYTerm::Application(_, ref subterms) | DYTerm::List(_, ref subterms) => {
                if !self.is_symbolic() {
                    SIZE_LEAF
                } else {
                    subterms.iter().map(TermTree::size).sum::<usize>() + 1
                }
            }
            DYTerm::Deconstructor(_, ref inner, _) => {
                if !self.is_symbolic() {
                    SIZE_LEAF
                } else {
                    TermTree::size(&**inner) + 1
                }
            }
        }
    }
}

impl<PT: ProtocolTypes> Clone for Term<PT> {
    fn clone(&self) -> Self {
        self.clone_detached()
    }
}

impl<PT: ProtocolTypes> Debug for Term<PT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let node = self.node.borrow();
        f.debug_struct("Term")
            .field("term", &node.term)
            .field("payloads", &node.payloads)
            .finish()
    }
}

impl<PT: ProtocolTypes> From<TermNode<PT>> for Term<PT> {
    fn from(node: TermNode<PT>) -> Self {
        Self {
            node: Rc::new(RefCell::new(node)),
        }
    }
}

impl<PT: ProtocolTypes> Term<PT> {
    /// A new (not shared yet) term out of a [`DYTerm`] and its optional payloads.
    #[must_use]
    pub fn new(term: DYTerm<PT>, payloads: Option<Payloads>) -> Self {
        TermNode { term, payloads }.into()
    }

    /// A new handle on the same [`TermNode`] (crate-private: no sharing outside a trace).
    #[must_use]
    pub(crate) fn share(&self) -> Self {
        Self {
            node: Rc::clone(&self.node),
        }
    }

    /// Shares `var` for the `@var` form of [`crate::term!`]; not to be called directly.
    #[doc(hidden)]
    #[must_use]
    pub fn __term_macro_share(&self) -> Self {
        self.share()
    }

    /// The [`DYTerm`] of the node.
    pub fn term(&self) -> Ref<'_, DYTerm<PT>> {
        Ref::map(self.node.borrow(), |node| &node.term)
    }

    /// The payloads of the node.
    pub fn payloads(&self) -> Ref<'_, Option<Payloads>> {
        Ref::map(self.node.borrow(), |node| &node.payloads)
    }

    /// Copies the term into fresh nodes, keeping its internal sharing.
    #[must_use]
    pub fn clone_detached(&self) -> Self {
        self.clone_detached_with(&mut HashMap::new())
    }

    /// [`Term::clone_detached`] sharing `copies` (node id to copy) across several terms.
    #[must_use]
    pub(crate) fn clone_detached_with(&self, copies: &mut HashMap<usize, Self>) -> Self {
        if let Some(copy) = copies.get(&self.node_id()) {
            return copy.share();
        }

        let node = self.node.borrow();
        let term = match &node.term {
            DYTerm::Variable(variable) => DYTerm::Variable(variable.clone()),
            DYTerm::Application(func, args) => DYTerm::Application(
                func.clone(),
                args.iter()
                    .map(|arg| arg.clone_detached_with(copies))
                    .collect(),
            ),
            DYTerm::List(typ, elements) => DYTerm::List(
                typ.clone(),
                elements
                    .iter()
                    .map(|element| element.clone_detached_with(copies))
                    .collect(),
            ),
            DYTerm::Deconstructor(typ, inner, query) => DYTerm::Deconstructor(
                typ.clone(),
                Box::new(inner.clone_detached_with(copies)),
                query.clone(),
            ),
        };
        let copy = Self::new(term, node.payloads.clone());
        // `self` is borrowed for the whole copy, so its address cannot be reused meanwhile.
        copies.insert(self.node_id(), copy.share());
        copy
    }

    /// Whether both terms point to the very same [`TermNode`] (i.e. the sub-term is shared, with
    /// the same payloads).
    #[must_use]
    pub fn is_shared_with(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.node, &other.node)
    }

    /// Identity of the underlying [`TermNode`], equal for the occurrences of a shared node.
    #[must_use]
    pub fn node_id(&self) -> usize {
        Rc::as_ptr(&self.node) as usize
    }

    /// Whether a node from `self` to the sub-term at `path` (both included) is shared.
    #[must_use]
    pub fn path_is_shared(&self, path: &[usize]) -> bool {
        if self.is_shared() {
            return true;
        }
        let Some((&index, rest)) = path.split_first() else {
            return false;
        };
        match &*self.term() {
            DYTerm::Application(_, args) | DYTerm::List(_, args) => {
                args.get(index).is_some_and(|arg| arg.path_is_shared(rest))
            }
            DYTerm::Deconstructor(_, inner, _) => index == 0 && inner.path_is_shared(rest),
            DYTerm::Variable(_) => false,
        }
    }

    /// A handle on the `index`-th strict sub-term, if any.
    fn child_handle(&self, index: usize) -> Option<Self> {
        match &*self.term() {
            DYTerm::Application(_, args) | DYTerm::List(_, args) => {
                args.get(index).map(Term::share)
            }
            DYTerm::Deconstructor(_, inner, _) => (index == 0).then(|| inner.share()),
            DYTerm::Variable(_) => None,
        }
    }

    pub(crate) fn rc(&self) -> &Rc<RefCell<TermNode<PT>>> {
        &self.node
    }

    pub(crate) fn from_rc(node: Rc<RefCell<TermNode<PT>>>) -> Self {
        Self { node }
    }

    /// Mutable access to the [`TermNode`], cloning it first (copy-on-write) if it is shared so
    /// that the other occurrences are left untouched.
    pub(crate) fn node_mut(&mut self) -> &mut TermNode<PT> {
        if Rc::strong_count(&self.node) > 1 {
            // Not `Rc::make_mut`: it would use `Clone`, which copies the whole sub-tree.
            let copy = {
                let node = self.node.borrow();
                TermNode {
                    term: node.term.shallow_clone(),
                    payloads: node.payloads.clone(),
                }
            };
            self.node = Rc::new(RefCell::new(copy));
        }
        Rc::get_mut(&mut self.node)
            .expect("the node is not shared anymore")
            .get_mut()
    }

    /// Mutable access to the [`DYTerm`] of the node, see [`Term::node_mut`].
    pub(crate) fn dy_mut(&mut self) -> &mut DYTerm<PT> {
        &mut self.node_mut().term
    }

    /// Mutable access to the payloads of the node, copying it first if it is shared.
    pub fn payloads_mut(&mut self) -> &mut Option<Payloads> {
        &mut self.node_mut().payloads
    }

    /// Calls `f` on every strict sub-term (the elements, the arguments or the source).
    fn for_each_child(&self, mut f: impl FnMut(&Self)) {
        match &*self.term() {
            DYTerm::Variable(_) => {}
            DYTerm::Application(_, args) | DYTerm::List(_, args) => args.iter().for_each(&mut f),
            DYTerm::Deconstructor(_, inner, _) => f(inner),
        }
    }

    /// Whether a strict sub-term carries payloads.
    fn has_payloads_below(&self) -> bool {
        let mut found = false;
        self.for_each_child(|t| found = found || t.payloads().is_some() || t.has_payloads_below());
        found
    }

    /// Height of term, considering non-symbolic terms as atoms
    pub fn height(&self) -> usize {
        match &*self.term() {
            DYTerm::Application(_, subterms) | DYTerm::List(_, subterms) => {
                if subterms.is_empty() || !self.is_symbolic() {
                    1
                } else {
                    1 + subterms.iter().map(Self::height).max().unwrap()
                }
            }
            _ => 1,
        }
    }

    /// When the term is a list, either a [`DYTerm::List`] or a list function symbol
    pub fn is_list(&self) -> bool {
        match &*self.term() {
            DYTerm::Variable(_) => false,
            DYTerm::Application(fd, _) => fd.is_list(),
            DYTerm::Deconstructor(..) => false,
            DYTerm::List(..) => true,
        }
    }

    /// When the term starts with an opaque function symbol (like encryption)
    pub fn is_opaque(&self) -> bool {
        match &*self.term() {
            DYTerm::Variable(_) => false,
            DYTerm::Application(fd, _) => fd.is_opaque(),
            DYTerm::Deconstructor(..) | DYTerm::List(..) => false,
        }
    }

    /// When the term starts with an opaque function symbol (like encryption)
    pub fn is_get(&self) -> bool {
        match &*self.term() {
            DYTerm::Variable(_) => false,
            DYTerm::Application(fd, _) => fd.is_get(),
            DYTerm::Deconstructor(..) | DYTerm::List(..) => false,
        }
    }

    /// When the term starts with a `no_bit` function symbol. We will never MakeMessage on, thus
    /// disabling applying any of the bit-level mutations.
    pub fn is_no_bit(&self) -> bool {
        match &*self.term() {
            DYTerm::Variable(_) => false,
            DYTerm::Application(fd, _) => fd.no_bit(),
            DYTerm::Deconstructor(..) | DYTerm::List(..) => false,
        }
    }

    /// When the term starts with a `no_det` function symbol.
    pub fn is_no_det(&self) -> bool {
        match &*self.term() {
            DYTerm::Variable(_) => false,
            DYTerm::Application(fd, _) => fd.no_det(),
            DYTerm::Deconstructor(..) | DYTerm::List(..) => false,
        }
    }

    /// When the term has a variable as sub-term (excluding strict-sub-terms of readable)
    pub fn has_variable(&self) -> bool {
        match &*self.term() {
            DYTerm::Variable(_) => true,
            DYTerm::Deconstructor(_, inner, _) => !self.is_readable() && inner.has_variable(),
            DYTerm::Application(_, args) | DYTerm::List(_, args) => {
                !self.is_readable() && args.iter().any(|arg| arg.has_variable())
            }
        }
    }

    /// When the term has a non-det sub-term (excluding strict-sub-terms of readable)
    pub fn has_no_det(&self) -> bool {
        match &*self.term() {
            DYTerm::Variable(_) => false,
            DYTerm::Deconstructor(_, inner, _) => {
                if self.is_no_det() {
                    return true;
                }
                !self.is_readable() && inner.has_no_det()
            }
            DYTerm::Application(_, args) | DYTerm::List(_, args) => {
                if self.is_no_det() {
                    return true;
                }
                !self.is_readable() && args.iter().any(|arg| arg.has_no_det())
            }
        }
    }

    /// Whether the term is readable, i.e. whether it has a payload that will be read before
    /// evaluating
    pub fn is_readable(&self) -> bool {
        if let Some(payload) = &*self.payloads() {
            payload.metadata.readable
        } else {
            false
        }
    }

    /// Erase all payloads in a term, including those under opaque function symbol
    pub fn erase_payloads_subterms(&mut self, is_subterm: bool) {
        let erase_self = is_subterm && self.payloads().is_some();
        if !erase_self && !self.has_payloads_below() {
            return; // nothing to erase: do not un-share the node
        }
        self.node_mut().erase_payloads(is_subterm);
    }

    /// Add a payload at the root position and start with a new payload.payload possibly different
    /// from payload.payload_0, erase payloads in strict sub-terms not under opaque
    pub fn add_payload_with_new(
        &mut self,
        payload_0: Vec<u8>,
        payload_new: Vec<u8>,
        with_metadata: Option<PayloadMetadata>,
    ) {
        *self.payloads_mut() = Some(new_payloads(payload_0, payload_new, with_metadata));
        self.erase_payloads_subterms(false);
    }

    /// Add a payload at the root position, erase payloads in strict sub-terms not under opaque
    pub fn add_payload(&mut self, payload_0: Vec<u8>) {
        self.add_payload_with_new(payload_0.clone(), payload_0, None)
    }

    /// Make and Add a payload at the root position, erase payloads in strict sub-terms
    pub fn make_payload<PB>(&mut self, ctx: &TraceContext<PB>) -> Result<(), Error>
    where
        PB: ProtocolBehavior<ProtocolTypes = PT>,
    {
        log::debug!("make_payload: about to symbolic evaluate to get eval_0...");
        let eval_0 = self.evaluate_symbolic(ctx)?; // we compute the original encoding, without
                                                   // payloads!
        self.add_payload(eval_0);
        Ok(())
    }

    /// Add a payload at the root position, erase payloads in strict sub-terms and make the payload
    /// readable.
    pub fn add_payload_readable(&mut self, payload: ConcreteMessage) {
        self.add_payload_with_new(payload.clone(), payload, Some(readable_metadata()));
    }

    /// Return all payloads contains in a term, even under opaque terms.
    /// Note that we keep the invariant that a non-symbolic term cannot have payloads in
    /// strict-subterms, see `add_payload/make_payload`.
    pub fn all_payloads(&self) -> Vec<Payloads> {
        let mut all = vec![];
        self.for_each_payload(&mut |payloads| all.push(payloads.clone()));
        all
    }

    /// Calls `f` on the payloads [`Term::all_payloads`] returns, without copying them.
    pub fn for_each_payload(&self, f: &mut impl FnMut(&Payloads)) {
        for term in self {
            if let Some(payloads) = &*term.payloads() {
                f(payloads);
            }
        }
    }

    /// Number of payloads in a term, without allocating (unlike `all_payloads().len()`, which
    /// materialises a `Vec` via the `&Term` iterator). Cheap enough for the hot mutation path.
    ///
    /// Mirrors the iterator's traversal exactly so the count equals `all_payloads().len()`: count
    /// this node's own payload, and recurse into sub-terms only while the node is symbolic (a
    /// non-symbolic term keeps the invariant that it has no payloads in its strict sub-terms).
    pub fn count_payloads(&self) -> usize {
        let mut n = usize::from(self.payloads().is_some());
        if self.is_symbolic() {
            if let DYTerm::Application(_, subterms) = &*self.term() {
                for subterm in subterms {
                    n += subterm.count_payloads();
                }
            }
        }
        n
    }

    /// Calls `f` on every payload of the term (copy-on-write), even under opaque terms.
    /// Note that we keep the invariant that a non-symbolic term cannot have payloads in
    /// strict-subterms, see `add_payload/make_payload`.
    pub fn for_each_payload_mut(&mut self, f: &mut impl FnMut(&mut Payloads)) {
        let below = self.has_payloads_below();
        if self.payloads().is_none() && !below {
            return; // do not un-share nodes without payloads
        }
        let node = self.node_mut();
        if let Some(payloads) = &mut node.payloads {
            f(payloads);
        }
        if !below {
            return;
        }
        match &mut node.term {
            DYTerm::Variable(_) => {}
            DYTerm::Application(_, sts) | DYTerm::List(_, sts) => {
                for st in sts {
                    st.for_each_payload_mut(f);
                }
            }
            DYTerm::Deconstructor(_, inner, _) => inner.for_each_payload_mut(f),
        }
    }

    /// Return all payloads contained in a term, except those under opaque or readable terms.
    /// The deeper the first in the returned vector.
    pub fn payloads_to_replace(&self) -> Vec<Payloads> {
        fn rec<PT: ProtocolTypes>(term: &Term<PT>, acc: &mut Vec<Payloads>) {
            if !term.is_opaque() && !term.is_readable() {
                term.for_each_child(|t| rec(t, acc));
            }
            if let Some(payload) = &*term.payloads() {
                acc.push(payload.clone());
            }
        }
        let mut acc = vec![];
        rec(self, &mut acc);
        acc
    }

    /// Return whether there is at least one payload, except those under opaque or readable terms.
    pub fn has_payload_to_replace(&self) -> bool {
        has_payload_to_replace_rec(self, true)
    }

    /// Appends `element` to a [`DYTerm::List`], checking it has the list's element type.
    ///
    /// Fails with [`Error::Term`] on a type mismatch or when the term is no list.
    pub fn push_element(&mut self, element: Self) -> Result<(), Error> {
        let index = match &*self.term() {
            DYTerm::List(_, elements) => elements.len(),
            _ => 0, // `insert_element` rejects a non-list before reaching the index
        };
        self.insert_element(index, element)
    }

    /// Inserts `element` at `index` in a [`DYTerm::List`], checking it has the list's element
    /// type. An `index` past the end appends. Fails on a cycle.
    pub fn insert_element(&mut self, index: usize, element: Self) -> Result<(), Error> {
        if !matches!(&*self.term(), DYTerm::List(..)) {
            return Err(Error::Term(format!(
                "[insert_element] {} is not a list",
                self.get_type_shape().name
            )));
        }
        // `element` keeps its nodes: it must not reach `self`, which would then contain itself.
        if element.has_child(self) {
            return Err(Error::Term(format!(
                "[insert_element] inserting\n{element}\nin\n{self}\nwould create a cycle"
            )));
        }
        insert_list_element(self.dy_mut(), index, element)
    }

    /// Return whether there is at least one payload, except those under opaque terms or readable
    /// and at the root.
    pub fn has_payload_to_replace_wo_root(&self) -> bool {
        has_payload_to_replace_rec(self, false)
    }
}

pub fn has_payload_to_replace_rec<PT: ProtocolTypes>(term: &Term<PT>, include_root: bool) -> bool {
    if let (Some(_), true) = (&*term.payloads(), include_root) {
        return true;
    }
    match &*term.term() {
        DYTerm::Variable(_) => {}
        DYTerm::Application(_, args) | DYTerm::List(_, args) => {
            if !term.is_opaque() && !term.is_readable() {
                for t in args {
                    if has_payload_to_replace_rec(t, true) {
                        return true;
                    }
                }
            }
        }
        DYTerm::Deconstructor(_, inner, _) => {
            if !term.is_opaque() && !term.is_readable() && has_payload_to_replace_rec(inner, true) {
                return true;
            }
        }
    }
    false
}

impl<PT: ProtocolTypes> fmt::Display for Term<PT> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.display_at_depth(0))
    }
}
impl<PT: ProtocolTypes> From<DYTerm<PT>> for Term<PT> {
    fn from(term: DYTerm<PT>) -> Self {
        Self::new(term, None)
    }
}

impl<PT: ProtocolTypes> From<Term<PT>> for DYTerm<PT> {
    fn from(term: Term<PT>) -> Self {
        Rc::try_unwrap(term.node).map_or_else(
            |shared| shared.borrow().term.clone(),
            |node| node.into_inner().term,
        )
    }
}

fn display_term_at_depth<PT: ProtocolTypes>(
    term: &DYTerm<PT>,
    depth: usize,
    is_bitstring: bool,
    is_readable: bool,
    is_shared: Option<usize>,
) -> String {
    let tabs = "\t".repeat(depth);
    let is_bitstring = if is_bitstring {
        if is_readable {
            "BS-READ//"
        } else {
            "BS//"
        }
    } else {
        ""
    };
    let is_shared = if let Some(share_id) = is_shared {
        &format!("SHARED({share_id})//")
    } else {
        ""
    };
    match term {
        DYTerm::Variable(ref v) => {
            format!("{tabs}{is_bitstring}{v}")
        }
        DYTerm::Application(ref func, ref args) => {
            let op_str = remove_prefix(func.name());
            let return_type = remove_prefix(func.shape().return_type.name);
            if args.is_empty() {
                format!("{tabs}{is_bitstring}{is_shared}{op_str} -> {return_type}")
            } else {
                let args_str = args
                    .iter()
                    .map(|arg| {
                        display_term_at_depth(
                            &arg.term(),
                            depth + 1,
                            !arg.is_symbolic(),
                            arg.is_readable(),
                            if arg.is_shared() {
                                arg.node_id().into()
                            } else {
                                None
                            },
                        )
                    })
                    .join(",\n");
                format!("{tabs}{is_bitstring}{is_shared}{op_str}(\n{args_str}\n{tabs}) -> {return_type}")
            }
        }
        DYTerm::List(ref typ, ref elements) => {
            let return_type = remove_prefix(typ.name);
            if elements.is_empty() {
                format!("{tabs}{is_bitstring}[] -> {return_type}")
            } else {
                let elements_str = elements
                    .iter()
                    .map(|element| {
                        display_term_at_depth(
                            &element.term(),
                            depth + 1,
                            !element.is_symbolic(),
                            element.is_readable(),
                            if element.is_shared() {
                                element.node_id().into()
                            } else {
                                None
                            },
                        )
                    })
                    .join(",\n");
                format!("{tabs}{is_bitstring}[\n{elements_str}\n{tabs}] -> {return_type}")
            }
        }
        DYTerm::Deconstructor(ref typ, ref inner, ref query) => {
            let return_type = remove_prefix(typ.name);
            let inner_str = display_term_at_depth(
                &inner.term(),
                depth + 1,
                !inner.is_symbolic(),
                inner.is_readable(),
                if inner.is_shared() {
                    inner.node_id().into()
                } else {
                    None
                },
            );
            format!(
                "{tabs}{is_bitstring}deconstruct[{query}](\n{inner_str}\n{tabs}) -> {return_type}"
            )
        }
    }
}

fn append_eval<'a, PT: ProtocolTypes>(term_eval: &Term<PT>, v: &mut Vec<TermRef<'a, PT>>) {
    if term_eval.is_symbolic() {
        term_eval.for_each_child(|subterm| append_eval(subterm, v));
    }
    v.push(TermRef::new(term_eval));
}

impl<PT: ProtocolTypes> TermType<PT> for Term<PT> {
    /// Evaluate terms into bitstrings and `EvaluatedTerm` (considering Payloads)
    fn evaluate_config<PB: ProtocolBehavior<ProtocolTypes = PT>>(
        &self,
        context: &TraceContext<PB>,
        with_payloads: bool,
    ) -> Result<(ConcreteMessage, Box<dyn EvaluatedTerm<PT>>), Error> {
        log::trace!("[evaluate_config] About to evaluate term (with_payloads: {with_payloads}):\n{}\n===================================================================", &self);
        // The shared nodes are evaluated once while this guard lives
        let mut eval_tree = EvalTree::empty();
        let (m, all_payloads) = self.eval_until_opaque(
            &mut eval_tree,
            context,
            with_payloads,
            false,
            &self.get_type_shape(),
        )?;
        // if let Some(mut e) = eval {
        if with_payloads && !all_payloads.is_empty() {
            let ft = format!("[evaluate_config] About to replace for a term {}\n payloads with contexts: {}\n-------------------------------------------------------------------",
                             self, all_payloads.iter().format(","));
            log::trace!("{}", ft);
            let res = replace_payloads(self, &mut eval_tree, all_payloads)?;
            log::trace!(
                "        / [payload]    We successfully evaluated the root term into: {res:?}"
            );
            Ok((res, m))
        } else {
            let eval = PB::any_get_encoding(m.as_ref());
            log::trace!(
                "        / [no_payload] We successfully evaluated the root term into: {eval:?}"
            );
            Ok((eval, m))
        }
    }

    fn resistant_id(&self) -> u32 {
        match &*self.term() {
            DYTerm::Variable(v) => v.resistant_id,
            DYTerm::Application(f, _) => f.resistant_id,
            DYTerm::List(typ, elements) => {
                let mut h = std::collections::hash_map::DefaultHasher::new();
                typ.hash(&mut h);
                for element in elements {
                    element.resistant_id().hash(&mut h);
                }
                let hash = std::hash::Hasher::finish(&h);
                (hash as u32) ^ ((hash >> 32) as u32)
            }
            DYTerm::Deconstructor(typ, inner, query) => {
                // Derive a stable id from the deconstructor's defining fields.
                // Using the inner id directly causes collisions between the deconstructor node and
                // its source (and between different deconstructors over the same source).
                let mut h = std::collections::hash_map::DefaultHasher::new();
                typ.hash(&mut h);
                inner.resistant_id().hash(&mut h);
                query.hash(&mut h);
                let hash = std::hash::Hasher::finish(&h);
                (hash as u32) ^ ((hash >> 32) as u32)
            }
        }
    }

    fn is_leaf(&self) -> bool {
        if self.is_symbolic() {
            match &*self.term() {
                DYTerm::Variable(_) => {
                    true // variable
                }
                DYTerm::Application(_, ref subterms) => {
                    subterms.is_empty() // constant
                }
                DYTerm::List(_, ref elements) => {
                    elements.is_empty() // empty list
                }
                // A deconstructor always wraps a source term, so it is never a leaf.
                DYTerm::Deconstructor(..) => false,
            }
        } else {
            true
        }
    }

    fn get_type_shape(&self) -> TypeShape<PT> {
        match &*self.term() {
            DYTerm::Variable(v) => v.typ.clone(),
            DYTerm::Application(function, _) => function.shape().return_type.clone(),
            DYTerm::Deconstructor(typ, _, _) | DYTerm::List(typ, _) => typ.clone(),
        }
    }

    fn name(&self) -> &'static str {
        if self.is_symbolic() {
            // we do not display this information for now
            match &*self.term() {
                DYTerm::Variable(v) => v.typ.name,
                DYTerm::Application(function, _) => function.name(),
                DYTerm::Deconstructor(typ, _, _) | DYTerm::List(typ, _) => typ.name,
            }
        } else {
            // let str =
            //     match &*self.term() {
            //     Term::Variable(v) => v.typ.name,
            //     Term::Application(function, _) => function.name(),
            // };
            // &format!("{}//{}", BITSTRING_NAME, str)
            BITSTRING_NAME
        }
    }

    fn mutate(&mut self, other: Self) -> Result<(), Error> {
        if self.is_shared_with(&other) {
            return Ok(());
        }
        // `self` takes the children of `other`: none of them may reach `self`.
        if other.has_child(self) {
            return Err(Error::Term(format!(
                "[mutate] replacing\n{self}\nwith\n{other}\nwould create a cycle"
            )));
        }
        // Only the node of `other` is copied (if shared): its sub-terms are shared with `self`.
        let node = Rc::try_unwrap(other.node).unwrap_or_else(|shared| {
            let node = shared.borrow();
            RefCell::new(TermNode {
                term: node.term.shallow_clone(),
                payloads: node.payloads.clone(),
            })
        });
        let node = node.into_inner();
        let mut slot = self
            .node
            .try_borrow_mut()
            .map_err(|_| Error::TermBug(format!("[mutate] the node of {self} is being read")))?;
        *slot = node;
        Ok(())
    }

    fn display_at_depth(&self, depth: usize) -> String {
        display_term_at_depth(
            &*self.term(),
            depth,
            !self.is_symbolic(),
            self.is_readable(),
            if self.is_shared() {
                self.node_id().into()
            } else {
                None
            },
        )
    }

    fn is_symbolic(&self) -> bool {
        self.payloads().is_none()
    }

    fn make_symbolic(&mut self) {
        self.erase_payloads_subterms(true); // true as we also want to remove payloads at top-level
    }

    fn get(&self, path: &[usize]) -> Result<TermRef<'_, PT>, Error> {
        let Some((&nb, rest)) = path.split_first() else {
            return Ok(TermRef::new(self));
        };
        let child = match &*self.term() {
            DYTerm::Application(_, args) | DYTerm::List(_, args) => args.get(nb).map(Term::share),
            DYTerm::Deconstructor(_, inner, _) => (nb == 0).then(|| inner.share()),
            DYTerm::Variable(_) => None,
        };
        let child = child.ok_or_else(|| {
            Error::TermBug(format!(
                "--> [get] Should never happen! invalid path {path:?} for term: {self}"
            ))
        })?;
        // The child is reached from `self`, so the view lives as long as `self` is borrowed.
        let view = child.get(rest)?;
        Ok(TermRef::new(&view))
    }
}

/// Having the same mutator for &'a mut `DYTerm` is not possible in Rust:
/// * <https://stackoverflow.com/questions/49057270/is-there-a-way-to-iterate-over-a-mutable-tree-to-get-a-random-node>
/// * <https://sachanganesh.com/programming/graph-tree-traversals-in-rust/>
impl<'a, PT: ProtocolTypes> IntoIterator for &'a Term<PT> {
    type IntoIter = std::vec::IntoIter<TermRef<'a, PT>>;
    type Item = TermRef<'a, PT>;

    fn into_iter(self) -> Self::IntoIter {
        let mut result = vec![];
        append_eval::<PT>(self, &mut result);
        result.into_iter()
    }
}

impl<PT: ProtocolTypes> Subterms<PT, Term<PT>> for Vec<Term<PT>> {
    /// Finds a subterm with the same type as `term`
    fn find_subterm_same_shape(&self, term: &Term<PT>) -> Option<&Term<PT>> {
        self.find_subterm(|subterm| term.get_type_shape() == subterm.get_type_shape())
    }

    /// Finds a subterm in this vector
    fn find_subterm<P: Fn(&&Term<PT>) -> bool + Copy>(&self, predicate: P) -> Option<&Term<PT>> {
        self.iter().find(predicate)
    }

    /// Finds all grand children/subterms which match the predicate.
    ///
    /// A grand subterm is defined as a subterm of a term in `self`.
    ///
    /// Each grand subterm is returned together with its parent and the index of the parent in
    /// `self`.
    fn filter_grand_subterms<P: Fn(&Term<PT>, &Term<PT>) -> bool + Copy>(
        &self,
        predicate: P,
    ) -> Vec<((usize, &Term<PT>), TermRef<'_, PT>)> {
        let mut found_grand_subterms = vec![];

        for (i, subterm) in self.iter().enumerate() {
            match &*subterm.term() {
                DYTerm::Variable(_) => {}
                DYTerm::Application(_, grand_subterms) | DYTerm::List(_, grand_subterms) => {
                    if subterm.is_symbolic() {
                        found_grand_subterms.extend(
                            grand_subterms
                                .iter()
                                .filter(|grand_subterm| predicate(subterm, grand_subterm))
                                .map(|grand_subterm| ((i, subterm), TermRef::new(grand_subterm))),
                        );
                    }
                }
                DYTerm::Deconstructor(_, inner, _) => {
                    if subterm.is_symbolic() && predicate(subterm, inner) {
                        found_grand_subterms.push(((i, subterm), TermRef::new(inner)));
                    }
                }
            };
        }

        found_grand_subterms
    }
}

#[cfg(test)]
mod tests {
    use crate::algebra::remove_prefix;

    #[test_log::test]
    fn test_normal() {
        assert_eq!(remove_prefix("test::test::Test"), "Test");
    }

    #[test_log::test]
    fn test_generic() {
        assert_eq!(remove_prefix("test::test::Test<Asdf>"), "Test<Asdf>");
    }

    #[test_log::test]
    fn test_generic_recursive() {
        assert_eq!(remove_prefix("test::test::Test<asdf::Asdf>"), "Test<Asdf>");
    }
}
