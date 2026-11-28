package vresource

import (
	"errors"
	"fmt"
	"sync"
)

var (
	ErrPoolExhausted = errors.New("virtual resource pool exhausted")
	ErrPoolShrink    = errors.New("cannot shrink pool below allocated")
	ErrNotAllocated  = errors.New("instance has no pool allocation")
	ErrDisabled      = errors.New("vre disabled")
)

// Seat is a logical reservation for one VPS.
type Seat struct {
	InstanceID string  `json:"instance_id"`
	RAMBytes   uint64  `json:"ram_bytes"`
	CPUCores   float64 `json:"cpu_cores"`
	Stopped    bool    `json:"stopped"`
}

// Snapshot is a point-in-time view of pool accounting.
type Snapshot struct {
	PhysicalRAM     uint64  `json:"physical_ram"`
	PhysicalCPU     float64 `json:"physical_cpu"`
	VirtualRAM      uint64  `json:"virtual_ram"`
	VirtualCPU      float64 `json:"virtual_cpu"`
	AllocatedRAM    uint64  `json:"allocated_ram"`
	AllocatedCPU    float64 `json:"allocated_cpu"`
	AvailableRAM    uint64  `json:"available_ram"`
	AvailableCPU    float64 `json:"available_cpu"`
	HostReserve     uint64  `json:"host_reserve"`
	ActualRAM       uint64  `json:"actual_ram"` // sum of cgroup memory.current when known
	ReclaimableRAM  uint64  `json:"reclaimable_ram"`
	CompressedZRAM  uint64  `json:"compressed_zram"`
	Seats           []Seat  `json:"seats,omitempty"`
}

// Pool tracks logical vRAM/vCPU seats.
type Pool struct {
	mu       sync.Mutex
	physicalRAM uint64
	physicalCPU float64
	virtualRAM  uint64
	virtualCPU  float64
	hostReserve uint64
	actualRAM   uint64
	reclaimable uint64
	compressed  uint64
	seats       map[string]Seat
}

func NewPool() *Pool {
	return &Pool{seats: map[string]Seat{}}
}

func (p *Pool) SetPhysical(ramBytes uint64, cpuCores float64, hostReserve uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.physicalRAM = ramBytes
	p.physicalCPU = cpuCores
	p.hostReserve = hostReserve
}

// ResizeVirtual sets virtual pool sizes. Shrinks below allocated are rejected.
func (p *Pool) ResizeVirtual(vram uint64, vcpu float64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var allocRAM uint64
	var allocCPU float64
	for _, s := range p.seats {
		allocRAM += s.RAMBytes
		allocCPU += s.CPUCores
	}
	if vram < allocRAM {
		return fmt.Errorf("%w: vram %d < allocated %d", ErrPoolShrink, vram, allocRAM)
	}
	if vcpu < allocCPU {
		return fmt.Errorf("%w: vcpu %.2f < allocated %.2f", ErrPoolShrink, vcpu, allocCPU)
	}
	p.virtualRAM = vram
	p.virtualCPU = vcpu
	return nil
}

func (p *Pool) ApplyFactors(vramFactor, vcpuFactor float64, vramAbs uint64, vcpuCores float64) error {
	p.mu.Lock()
	usable := p.physicalRAM
	if p.hostReserve < usable {
		usable -= p.hostReserve
	} else {
		usable = 0
	}
	physCPU := p.physicalCPU
	p.mu.Unlock()

	vram := vramAbs
	if vram == 0 {
		vram = uint64(float64(usable) * vramFactor)
	}
	vcpu := vcpuCores
	if vcpu <= 0 {
		vcpu = physCPU * vcpuFactor
	}
	return p.ResizeVirtual(vram, vcpu)
}

func (p *Pool) Allocate(id string, ram uint64, cpu float64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if id == "" {
		return errors.New("empty instance id")
	}
	if _, ok := p.seats[id]; ok {
		return nil // idempotent
	}
	var allocRAM uint64
	var allocCPU float64
	for _, s := range p.seats {
		allocRAM += s.RAMBytes
		allocCPU += s.CPUCores
	}
	if allocRAM+ram > p.virtualRAM {
		return fmt.Errorf("%w: ram", ErrPoolExhausted)
	}
	if allocCPU+cpu > p.virtualCPU {
		return fmt.Errorf("%w: cpu", ErrPoolExhausted)
	}
	p.seats[id] = Seat{InstanceID: id, RAMBytes: ram, CPUCores: cpu}
	return nil
}

func (p *Pool) Release(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.seats, id)
}

func (p *Pool) ResizeSeat(id string, ram uint64, cpu float64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	old, ok := p.seats[id]
	if !ok {
		return ErrNotAllocated
	}
	var allocRAM uint64
	var allocCPU float64
	for sid, s := range p.seats {
		if sid == id {
			continue
		}
		allocRAM += s.RAMBytes
		allocCPU += s.CPUCores
	}
	if allocRAM+ram > p.virtualRAM {
		return fmt.Errorf("%w: ram", ErrPoolExhausted)
	}
	if allocCPU+cpu > p.virtualCPU {
		return fmt.Errorf("%w: cpu", ErrPoolExhausted)
	}
	old.RAMBytes = ram
	old.CPUCores = cpu
	p.seats[id] = old
	return nil
}

func (p *Pool) SetStopped(id string, stopped bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if s, ok := p.seats[id]; ok {
		s.Stopped = stopped
		p.seats[id] = s
	}
}

func (p *Pool) SetActual(actual, reclaimable, compressed uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.actualRAM = actual
	p.reclaimable = reclaimable
	p.compressed = compressed
}

func (p *Pool) Snapshot() Snapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	var allocRAM uint64
	var allocCPU float64
	seats := make([]Seat, 0, len(p.seats))
	for _, s := range p.seats {
		allocRAM += s.RAMBytes
		allocCPU += s.CPUCores
		seats = append(seats, s)
	}
	availRAM := uint64(0)
	if p.virtualRAM > allocRAM {
		availRAM = p.virtualRAM - allocRAM
	}
	availCPU := 0.0
	if p.virtualCPU > allocCPU {
		availCPU = p.virtualCPU - allocCPU
	}
	return Snapshot{
		PhysicalRAM:    p.physicalRAM,
		PhysicalCPU:    p.physicalCPU,
		VirtualRAM:     p.virtualRAM,
		VirtualCPU:     p.virtualCPU,
		AllocatedRAM:   allocRAM,
		AllocatedCPU:   allocCPU,
		AvailableRAM:   availRAM,
		AvailableCPU:   availCPU,
		HostReserve:    p.hostReserve,
		ActualRAM:      p.actualRAM,
		ReclaimableRAM: p.reclaimable,
		CompressedZRAM: p.compressed,
		Seats:          seats,
	}
}

// RestoreSeats rebuilds allocations from inventory (worker restart recovery).
func (p *Pool) RestoreSeats(seats []Seat) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seats = map[string]Seat{}
	for _, s := range seats {
		if s.InstanceID == "" {
			continue
		}
		p.seats[s.InstanceID] = s
	}
}
