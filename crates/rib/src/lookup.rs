// Copyright (C) 2026-present The NetCalyx Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! LPM lookup: resolving one address against `(context, afi-safi)` into the
//! best-matching route.
//!
//! A lookup tries [`RibView`]s in precedence order (`loc-rib` first, then the
//! adj-ribs) and, within an adj-rib view, resolves the caller's neighbor
//! address to a peer through [`PeerIndex`](crate::peers::PeerIndex) rather
//! than scanning every peer. When an address is ambiguous (ties to several
//! candidates) or no neighbor was given at all, the result is the lowest
//! `(peer_address, bgp_id)` among the peers that have a match — arbitrary, but
//! deterministic across calls.
//!
//! A lookup returns one [`Match`]: the active path (best, else primary, else
//! lowest path-id) of the first view with a hit. The complete route includes
//! its router-local peer ID (`Route::peer`, `None` for loc-rib).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use ipnet::{Ipv4Net, Ipv6Net};
use prefix_trie::{Prefix, PrefixMap};
use smallvec::SmallVec;

use netcalyx_bgp_pkt::nlri::RouteDistinguisher;
use netcalyx_bmp_pkt::PeerKey;

use crate::model::{AfiSafiTable, MultiRoute, PeerId, Route, RouterRib};
use crate::types::{AfiSafiType, LabeledRouteExtra, RibContext, RibView, TableId};

// RIB views and their precedence

/// Order in which views are consulted for a lookup: loc-rib is authoritative,
/// otherwise fall back to the nearest available view.
pub const DEFAULT_VIEW_ORDER: [RibView; 5] = [
    RibView::Loc,
    RibView::AdjOutPre,
    RibView::AdjOutPost,
    RibView::AdjInPost,
    RibView::AdjInPre,
];

// Lookup addressing

/// Complete address of one trie: `context` + `afi_safi` pick the table (see
/// [`TableId`]), and `rd` picks the per-RD trie within it for the L3VPN
/// families. Together with an IP address, this is everything a lookup needs
/// to run an LPM. The caller derives it from whatever context it has at
/// hand; we never guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LookupTarget {
    pub context: RibContext,
    pub afi_safi: AfiSafiType,
    /// NLRI route distinguisher, for the per-RD tries of the L3VPN families.
    pub rd: Option<RouteDistinguisher>,
}

impl LookupTarget {
    pub fn new(context: RibContext, afi_safi: AfiSafiType) -> Self {
        Self {
            context,
            afi_safi,
            rd: None,
        }
    }

    pub fn with_rd(mut self, rd: RouteDistinguisher) -> Self {
        self.rd = Some(rd);
        self
    }

    pub fn table_id(&self) -> TableId {
        TableId {
            context: self.context,
            afi_safi: self.afi_safi,
        }
    }
}

/// A single address lookup against one router's RIB.
pub struct LookupRequest<'a, A> {
    /// The address being resolved.
    pub addr: A,
    /// Resolves which peer's adj-rib to read; unused when the match comes from
    /// loc-rib.
    pub neighbor: Option<IpAddr>,
    /// Tried in order; first hit wins. Array because one address can be
    /// valid in more than one context — e.g. look up in a VRF first, then
    /// fall back to the global table for L3vpn routes.
    pub targets: &'a [LookupTarget],
    pub view_order: &'a [RibView],
}

impl<'a, A> LookupRequest<'a, A> {
    pub fn new(addr: A, targets: &'a [LookupTarget]) -> Self {
        Self {
            addr,
            neighbor: None,
            targets,
            view_order: &DEFAULT_VIEW_ORDER,
        }
    }

    pub fn neighbor(mut self, neighbor: Option<IpAddr>) -> Self {
        self.neighbor = neighbor;
        self
    }

    pub fn view_order(mut self, order: &'a [RibView]) -> Self {
        self.view_order = order;
        self
    }
}

/// What a lookup returns: the active path (see [`MultiRoute::active_path_of`])
/// of the first [`RibView`] with a hit.
#[derive(Debug, Clone)]
pub struct Match<P, E> {
    /// The trie node that matched, i.e. the LPM result.
    pub prefix: P,
    /// The complete active path, with shared attributes and a typed payload.
    pub route: Route<E>,
    /// Which of the five views answered.
    pub view: RibView,
    /// The `(context, afi-safi[, rd])` the match came from, echoed back for
    /// callers juggling more than one target per lookup.
    pub target: LookupTarget,
}

/// Selects the address and table families supported by a typed [`lookup`].
///
/// Implemented for IPv4/IPv6 prefixes with either `()` (unicast) or
/// [`LabeledRouteExtra`] (labeled unicast and VPN) payloads.
pub trait LookupPrefix<E>: Prefix + Copy {
    /// Address type corresponding to this prefix family.
    type Addr: Copy;

    /// Converts an address of this family to a host prefix.
    fn host_prefix(addr: Self::Addr) -> Self;

    /// Selects a typed trie, or returns `None` for an incompatible table,
    /// an absent view, or a VPN target without a populated RD.
    fn trie(
        table: &AfiSafiTable,
        view: RibView,
        rd: Option<RouteDistinguisher>,
    ) -> Option<&PrefixMap<Self, Arc<MultiRoute<E>>>>;
}

macro_rules! impl_lookup_prefix {
    ($prefix:ty, $addr:ty, $bits:literal, $unicast:ident, $labeled:ident, $vpn:ident) => {
        impl LookupPrefix<()> for $prefix {
            type Addr = $addr;

            fn host_prefix(addr: Self::Addr) -> Self {
                Self::new(addr, $bits).expect("host prefix length is valid")
            }

            fn trie(
                table: &AfiSafiTable,
                view: RibView,
                _rd: Option<RouteDistinguisher>,
            ) -> Option<&PrefixMap<Self, Arc<MultiRoute<()>>>> {
                match table {
                    AfiSafiTable::$unicast(rib) => Some(&rib.view(view)?.routes),
                    _ => None,
                }
            }
        }

        impl LookupPrefix<LabeledRouteExtra> for $prefix {
            type Addr = $addr;

            fn host_prefix(addr: Self::Addr) -> Self {
                <Self as LookupPrefix<()>>::host_prefix(addr)
            }

            fn trie(
                table: &AfiSafiTable,
                view: RibView,
                rd: Option<RouteDistinguisher>,
            ) -> Option<&PrefixMap<Self, Arc<MultiRoute<LabeledRouteExtra>>>> {
                match table {
                    AfiSafiTable::$labeled(rib) => Some(&rib.view(view)?.routes),
                    AfiSafiTable::$vpn(rib) => rib.view(view)?.table_ref(rd?),
                    _ => None,
                }
            }
        }
    };
}

impl_lookup_prefix!(
    Ipv4Net,
    Ipv4Addr,
    32,
    Ipv4Unicast,
    Ipv4LabeledUnicast,
    L3VpnIpv4Unicast
);

impl_lookup_prefix!(
    Ipv6Net,
    Ipv6Addr,
    128,
    Ipv6Unicast,
    Ipv6LabeledUnicast,
    L3VpnIpv6Unicast
);

// Lookup

/// Try targets in order; the first hit with the requested types wins.
///
/// For example, `lookup::<Ipv4Net, ()>` searches IPv4 unicast targets;
/// `lookup::<Ipv4Net, LabeledRouteExtra>` searches labeled IPv4 and VPN
/// targets. Incompatible target types are skipped.
///
/// The request address must have the same family as `P`:
///
/// ```
/// use ipnet::{Ipv4Net, Ipv6Net};
/// use netcalyx_rib::{LookupRequest, RouterRib, lookup};
/// use std::net::{Ipv4Addr, Ipv6Addr};
///
/// let rib = RouterRib::default();
/// let v4 = LookupRequest::new(Ipv4Addr::LOCALHOST, &[]);
/// let v6 = LookupRequest::new(Ipv6Addr::LOCALHOST, &[]);
/// assert!(lookup::<Ipv4Net, ()>(&rib, &v4).is_none());
/// assert!(lookup::<Ipv6Net, ()>(&rib, &v6).is_none());
/// ```
///
/// ```compile_fail
/// use std::net::Ipv6Addr;
/// use ipnet::Ipv4Net;
/// use netcalyx_rib::{LookupRequest, RouterRib, lookup};
///
/// let request = LookupRequest::new(Ipv6Addr::LOCALHOST, &[]);
/// let _ = lookup::<Ipv4Net, ()>(&RouterRib::default(), &request);
/// ```
///
/// ```compile_fail
/// use std::net::Ipv4Addr;
/// use ipnet::Ipv6Net;
/// use netcalyx_rib::{LookupRequest, RouterRib, lookup};
///
/// let request = LookupRequest::new(Ipv4Addr::LOCALHOST, &[]);
/// let _ = lookup::<Ipv6Net, ()>(&RouterRib::default(), &request);
/// ```
pub fn lookup<P, E>(rib: &RouterRib, req: &LookupRequest<'_, P::Addr>) -> Option<Match<P, E>>
where
    P: LookupPrefix<E>,
    E: Clone,
{
    req.targets
        .iter()
        .find_map(|target| lookup_target(rib, target, req.addr, req.neighbor, req.view_order))
}

fn lookup_target<P, E>(
    rib: &RouterRib,
    target: &LookupTarget,
    addr: P::Addr,
    neighbor: Option<IpAddr>,
    view_order: &[RibView],
) -> Option<Match<P, E>>
where
    P: LookupPrefix<E>,
    E: Clone,
{
    let table = rib.tables.get(&target.table_id())?.as_ref();
    let neighbor_peers = neighbor.map(|a| rib.resolve_peer(target.context, a));

    let net = P::host_prefix(addr);
    let hit = lookup_views(rib, neighbor_peers, view_order, net, |view| {
        P::trie(table, view, target.rd)
    })?;

    Some(to_owned(hit, target))
}

type ViewHit<'a, P, E> = (Option<PeerKey>, P, &'a Route<E>, RibView);

/// Walk the views in precedence order, returning the first active path found.
/// All peers share one trie per view, so the LPM is taken per peer: the
/// deepest node holding a path from that peer, not just the trie's deepest.
fn lookup_views<'a, P, E>(
    rib: &'a RouterRib,
    neighbor_peers: Option<&[PeerId]>,
    view_order: &[RibView],
    net: P,
    trie: impl Fn(RibView) -> Option<&'a PrefixMap<P, Arc<MultiRoute<E>>>>,
) -> Option<ViewHit<'a, P, E>>
where
    P: Prefix + Copy + 'a,
    E: 'a,
{
    for &view in view_order {
        let Some(t) = trie(view) else {
            continue;
        };

        let hit = match view {
            RibView::Loc => deepest_for(t, &net, None)
                .and_then(|(prefix, m)| Some((None, prefix, m.active_path_of(None)?))),

            _ => adj_hit(rib, neighbor_peers, t, &net).and_then(|(id, pk, prefix, m)| {
                Some((Some(pk), prefix, m.active_path_of(Some(id))?))
            }),
        };

        if let Some((peer, prefix, route)) = hit {
            return Some((peer, prefix, route, view));
        }
    }
    None
}

/// Deepest node covering `net` with a path tagged `peer`. Tries the trie's own
/// LPM first and only walks the covering chain when that node lacks `peer`.
fn deepest_for<'a, P, E>(
    trie: &'a PrefixMap<P, Arc<MultiRoute<E>>>,
    net: &P,
    peer: Option<PeerId>,
) -> Option<(P, &'a MultiRoute<E>)>
where
    P: Prefix + Copy + 'a,
{
    let hit = match trie.get_lpm(net) {
        Some(hit) if hit.1.has(peer) => Some(hit),
        Some(_) => trie.cover(net).filter(|(_, m)| m.has(peer)).last(),
        None => None,
    };

    hit.map(|(prefix, m)| (prefix, m.as_ref()))
}

/// `neighbor_peers` is the peers carrying the caller's neighbor address, or
/// `None` when the caller named no neighbor and any peer may answer. With
/// several candidates, the lowest `(peer_address, bgp_id)` among those with a
/// path wins: arbitrary, but deterministic across calls.
fn adj_hit<'a, P, E>(
    rib: &'a RouterRib,
    neighbor_peers: Option<&[PeerId]>,
    trie: &'a PrefixMap<P, Arc<MultiRoute<E>>>,
    net: &P,
) -> Option<(PeerId, PeerKey, P, &'a MultiRoute<E>)>
where
    P: Prefix + Copy + 'a,
{
    if let Some(&[id]) = neighbor_peers {
        let (prefix, multi) = deepest_for(trie, net, Some(id))?;
        return Some((id, *rib.peers.key(id)?, prefix, multi));
    }

    // The lowest-keyed peer may only hold a shorter prefix, so walk the chain.
    // Deepest covering node per peer; later (longer) nodes overwrite earlier.
    let mut hits: SmallVec<[(PeerId, P, &'a MultiRoute<E>); 4]> = SmallVec::new();
    for (prefix, multi) in trie.cover(net) {
        for id in multi.paths.iter().filter_map(|r| r.peer) {
            if neighbor_peers.is_some_and(|c| !c.contains(&id)) {
                continue;
            }

            match hits.iter_mut().find(|(h, ..)| *h == id) {
                Some(h) => *h = (id, prefix, multi.as_ref()),
                None => hits.push((id, prefix, multi.as_ref())),
            }
        }
    }

    hits.into_iter()
        .filter_map(|(id, prefix, multi)| Some((id, *rib.peers.key(id)?, prefix, multi)))
        .min_by_key(|(_, pk, ..)| (pk.peer_address(), pk.bgp_id()))
}

fn to_owned<P, E>(hit: ViewHit<'_, P, E>, target: &LookupTarget) -> Match<P, E>
where
    E: Clone,
{
    let (_, prefix, route, view) = hit;
    Match {
        prefix,
        route: route.clone(),
        view,
        target: *target,
    }
}

#[cfg(test)]
mod tests;
