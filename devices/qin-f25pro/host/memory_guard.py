"""Offline candidate range validation; never authorizes a physical boot.
Only use after authenticating a live LK FDT for the exact device/boot. Dynamic
reservations and incomplete maps fail closed. Extra protected intervals (loader,
framebuffer, payload, ramdisk, DTB, etc.) must be supplied by the caller.
"""
from boot_audit import Invalid

def interval(start,size):
    if type(start) is not int or type(size) is not int or start<0 or size<=0 or start+size>1<<64:
        raise Invalid('invalid physical interval')
    return start,start+size

def validate_candidate(entry,base,size,extra_protected,*,live_capture_confirmed=False):
    if not live_capture_confirmed:
        raise Invalid('static or unauthenticated memory map')
    if not isinstance(extra_protected,dict) or not extra_protected:
        raise Invalid('caller must supply protected boot components')
    a,b=interval(base,size)
    if a%0x4000 or b%0x4000:raise Invalid('not aligned to 16 KiB')
    mem=[interval(*r) for v in entry['memory_nodes'].values() for r in v]
    if not any(s<=a and b<=e for s,e in mem):
        raise Invalid('candidate not contained in one declared RAM range')
    protected=list(('memreserve',interval(*r)) for r in entry['memreserve'])
    for name,n in entry['reserved_memory'].items():
        if n.get('status','okay') not in ('ok','okay'):continue
        if not n.get('reg'):raise Invalid('unresolved reservation: '+name)
        protected.extend((name,interval(*r)) for r in n['reg'])
    for name,ranges in extra_protected.items():
        if not ranges:raise Invalid('missing protected region: '+name)
        protected.extend((name,interval(*r)) for r in ranges)
    for name,(s,e) in protected:
        if a<e and s<b:raise Invalid('candidate overlaps '+name)
    return {'candidate':[a,b],'offline_interval_check_passed':True,
            'device_boot_authorized':False}
