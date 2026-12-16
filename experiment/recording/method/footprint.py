"""Attribute final GCC linker map ranges to the eligible target translation unit."""
from pathlib import Path
import re
import struct
import hashlib
from archive import digest, require


def sections(path):
    data=path.read_bytes();require(data[:6]==b'\x7fELF\x02\x01','requires ELF64 little endian')
    off=struct.unpack_from('<Q',data,40)[0];stride,count,index=struct.unpack_from('<HHH',data,58)
    rows=[struct.unpack_from('<IIQQQQIIQQ',data,off+i*stride) for i in range(count)]
    names=data[rows[index][4]:rows[index][4]+rows[index][5]]
    return {names[r[0]:].split(b'\0',1)[0].decode():r for r in rows if r[0]}


def ranges(path):
    text=path.read_text().split('Linker script and memory map',1)[-1]
    text=re.sub(r'\n (\.[\w.$-]+)\s*\n\s+(?=0x)',r'\n \1 ',text)
    expr=r'^ (\S+)\s+(0x[\da-fA-F]+)\s+(0x[\da-fA-F]+)(?:\s+([^\n]+?))?\s*$'
    for line in text.splitlines():
        m=re.match(expr,line)
        if m:yield m[1],int(m[2],16),int(m[3],16),(m[4] or '').strip()


def merged_size(intervals):
    total=end=0
    for left,right in sorted(intervals):
        total+=max(0,right-max(left,end));end=max(end,right)
    return total


def functions(path):
    data=path.read_bytes(); sec=sections(path); syms=sec['.symtab']; names_table=sec['.strtab'];names=data[names_table[4]:names_table[4]+names_table[5]]; found={}
    for pos in range(syms[4],syms[4]+syms[5],syms[9]):
        name,info,_,idx,addr,size=struct.unpack_from('<IBBHQQ',data,pos)
        if info&15==2 and idx and size:
            found[names[name:].split(b'\0',1)[0].decode()]=(addr,size)
    return found


def measure(exe,obj,symbol,fixed):
    elf=exe.read_bytes();elf_sections=sections(exe); obj_sections=sections(obj); mp=Path(str(exe)+'.map'); rows=list(ranges(mp))
    linked=functions(Path(str(exe)+'.full')); target=functions(obj); own=[];padding=[];shared=[]; unresolved=[]
    require(symbol in target and symbol in linked,'eligible symbol missing')
    # The jsmn helpers are inlined even at O0. zlib also exports unrelated combine and wrapper routines.
    excluded={'adler32_z':{'adler32','adler32_combine','adler32_combine64','adler32_combine_'},'jsmn_parse':{'jsmn_init'}}
    for name,(_,size) in target.items():
        if name in excluded.get(symbol,set()):continue
        require(name in linked and linked[name][1]==size,'target and linked symbol sizes disagree')
        addr=linked[name][0];own.append({'section':'.text','symbol':name,'address':addr,'bytes':size})
    for i,(section,addr,size,owner) in enumerate(rows):
        if not size or Path(owner).name!='target.o' or not section.startswith(('.text','.rodata')):continue
        if i and rows[i-1][0]=='*fill*' and rows[i-1][1]+rows[i-1][2]==addr:
            padding.append({'before':section,'address':rows[i-1][1],'bytes':rows[i-1][2]})
        if not section.startswith('.rodata'):continue
        hdr=obj_sections[section]; final=elf_sections['.rodata']
        if hdr[2]&16 and hdr[9]:
            # ld may list merged constants at a nominal address beyond the output section.
            # Match each aligned input literal against the actual read-only load bytes.
            width=hdr[9];constants=obj.read_bytes()[hdr[4]:hdr[4]+hdr[5]];pool=elf[final[4]:final[4]+final[5]]
            fixed_constants={}
            for path in fixed:
                fh=sections(path).get(section)
                if fh and fh[9]==width:
                    vals=path.read_bytes()[fh[4]:fh[4]+fh[5]];fixed_constants[path.name]={vals[k:k+width] for k in range(0,len(vals),width)}
            for k in range(0,len(constants),width):
                value=constants[k:k+width];addresses=[final[3]+j for j in range(0,len(pool)-width+1) if (final[3]+j)%hdr[8]==0 and pool[j:j+width]==value]
                if len(addresses)!=1:unresolved.append({'section':section,'offset':k,'possible_addresses':addresses});continue
                item={'section':section,'address':addresses[0],'bytes':width,'input_offset':k};own.append(item)
                for objname,values in fixed_constants.items():
                    if value in values:shared.append({**item,'object':objname})
        else:
            require(final[3]<=addr and addr+size<=final[3]+final[5] and size==hdr[5],'read-only range outside final ELF')
            own.append({'section':section,'address':addr,'bytes':size})
    for sec,hdr in obj_sections.items():
        if hdr[5] and sec.startswith('.rodata') and not any(row['section']==sec for row in own) and not any(row['section']==sec for row in unresolved):unresolved.append({'section':sec,'reason':'no linked attribution'})
    def size(prefix):return merged_size([(r['address'],r['address']+r['bytes']) for r in own if r['section'].startswith(prefix)])
    code=size('.text');data=size('.rodata')
    # Include linked addresses as well as bytes for a conservative identity test.
    h=hashlib.sha256()
    for item in sorted({(r['address'],r['bytes'],'.text' if r['section'].startswith('.text') else '.rodata') for r in own}):
        addr,count,section=item;header=elf_sections[section];pos=header[4]+addr-header[3]
        require(header[3]<=addr and addr+count<=header[3]+header[5], 'target bytes out of range')
        h.update(struct.pack('<QQ',addr,count));h.update(elf[pos:pos+count])
    return {'linked_target_sha256':None if unresolved else h.hexdigest(),'elf_sha256':digest(exe),'target_sha256':digest(obj),'map_sha256':digest(mp),'ranges':own,'shared_ranges':shared,'linker_padding':padding,'pooled_unresolved':unresolved,'code_bytes':code,'rodata_bytes':data if not unresolved else None,'footprint_bytes':code+data if not unresolved else None,'file_bytes':exe.stat().st_size}
