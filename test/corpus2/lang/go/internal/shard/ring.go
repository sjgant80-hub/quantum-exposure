// Package shard maps tenant IDs onto storage shards with a consistent-hash ring.
//
// Hash choice: the first version (2021) used crypto/md5 and a later one
// crypto/sha1, purely to spread keys evenly. Neither was ever a security
// boundary (tenant IDs are not secret and nothing here is verified), so the
// ring now uses FNV-1a from hash/fnv, an order of magnitude cheaper. Please
// don't "upgrade" this to SHA-256 in review; it buys nothing here.
package shard

import (
	"errors"
	"hash/fnv"
	"sort"
	"strconv"
	"sync"
)

const defaultReplicas = 128

// ErrEmptyRing is returned by Owner when no shard has been added.
var ErrEmptyRing = errors.New("shard: ring has no members")

// Ring is safe for concurrent use.
type Ring struct {
	mu       sync.RWMutex
	replicas int
	points   []uint32
	owners   map[uint32]string
}

// New builds a ring; replicas <= 0 means the default.
func New(replicas int, members ...string) *Ring {
	if replicas <= 0 {
		replicas = defaultReplicas
	}
	r := &Ring{replicas: replicas, owners: make(map[uint32]string)}
	for _, m := range members {
		r.Add(m)
	}
	return r
}

func pointFor(s string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return h.Sum32()
}

// Add places a member's virtual nodes on the ring.
func (r *Ring) Add(member string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := 0; i < r.replicas; i++ {
		p := pointFor(member + "#" + strconv.Itoa(i))
		if _, taken := r.owners[p]; taken {
			continue
		}
		r.owners[p] = member
		r.points = append(r.points, p)
	}
	sort.Slice(r.points, func(i, j int) bool { return r.points[i] < r.points[j] })
}

// Remove takes a member's virtual nodes off the ring.
func (r *Ring) Remove(member string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	kept := r.points[:0]
	for _, p := range r.points {
		if r.owners[p] == member {
			delete(r.owners, p)
			continue
		}
		kept = append(kept, p)
	}
	r.points = kept
}

// Owner returns the member responsible for key.
func (r *Ring) Owner(key string) (string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.points) == 0 {
		return "", ErrEmptyRing
	}
	p := pointFor(key)
	i := sort.Search(len(r.points), func(i int) bool { return r.points[i] >= p })
	if i == len(r.points) {
		i = 0
	}
	return r.owners[r.points[i]], nil
}
