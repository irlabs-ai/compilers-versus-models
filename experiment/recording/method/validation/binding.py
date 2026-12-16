"""Validate relocated probe text against its input object and timed image. Adapted from the registered jsmn audit."""
import hashlib
import struct
from common import footprint, require

def checked_offsets(obj, main, probe, symbol):
    files=[obj,main,probe];data=[f.read_bytes() for f in files];sections=[footprint.sections(f) for f in files]
    starts=[footprint.functions(f)[symbol] for f in files];size=starts[0][1]
    require(all(s==size for _,s in starts),'parser target sizes disagree')
    def span(blob,header,address,length):
        require(header[3]<=address and address+length<=header[3]+header[5],'range outside section')
        offset=header[4]+address-header[3];return blob[offset:offset+length]
    code=[bytearray(span(blob,sec['.text'],addr,size)) for blob,sec,(addr,_) in zip(data,sections,starts)]
    rel=sections[0].get('.rela.text');sym=sections[0]['.symtab'];table=struct.unpack_from('<Q',data[0],40)[0];stride=struct.unpack_from('<H',data[0],58)[0];records=[]
    if rel:
        for i in range(rel[4],rel[4]+rel[5],rel[9]):
            offset,info,addend=struct.unpack_from('<QQq',data[0],i);off=offset-starts[0][0]
            if not 0<=off<size:continue
            require(off+4<=size,'relocation crosses symbol end')
            if info&0xffffffff==4:
                nameoff,_,_,idx,_,_=struct.unpack_from('<IBBHQQ',data[0],sym[4]+(info>>32)*sym[9]); table0=sections[0]['.strtab'][4];end=data[0].index(0,table0+nameoff);name=data[0][table0+nameoff:end]
                require(not idx and addend==-4 and name==b'memcpy','unsupported PLT import')
                for j in (1,2):
                    sec=sections[j];blob=data[j];loc=starts[j][0]+off+4+struct.unpack_from('<i',code[j],off)[0]
                    stub=span(blob,sec['.plt'],loc,6);require(stub[:2]==b'\xff\x25','unsupported PLT stub')
                    slot=loc+6+struct.unpack_from('<i',stub,2)[0];r=sec['.rela.plt']; refs=[k for site,k,_ in struct.iter_unpack('<QQq',blob[r[4]:r[4]+r[5]]) if site==slot]; require(len(refs)==1 and refs[0]&0xffffffff==7,'unbound jump slot')
                    dyn=sec['.dynsym'];n=struct.unpack_from('<I',blob,dyn[4]+(refs[0]>>32)*dyn[9])[0]+sec['.dynstr'][4]
                    require(blob[n:blob.index(0,n)]==name,'different PLT callee')
                records.append({'offset':off,'type':'R_X86_64_PLT32','symbol':name.decode()})
                for b in code:b[off:off+4]=b'\x00'*4
                continue
            require(info&0xffffffff==2,'unsupported relocation')
            _,st_info,_,idx,value,_=struct.unpack_from('<IBBHQQ',data[0],sym[4]+(info>>32)*sym[9]);hdr=struct.unpack_from('<IIQQQQIIQQ',data[0],table+idx*stride)
            require(st_info&15 in (0,1,3) and idx and hdr[1]==1 and hdr[2]&7==2,'expected a read-only allocated section')
            original=data[0][hdr[4]:hdr[4]+hdr[5]];addresses=[]
            for j in (1,2):
                # R_X86_64_PC32 stores S + A - P. Recover the beginning of the original section from S.
                base=struct.unpack_from('<i',code[j],off)[0]+starts[j][0]+off-addend-value
                linked=bytearray(span(data[j],sections[j]['.rodata'],base,len(original)))
                table_name=next(n for n,h in sections[0].items() if h==hdr)
                reltab=sections[0].get('.rela'+table_name)
                if reltab:
                    # GCC jump tables store signed displacements to the target's own .text.
                    # Verify S + A - P for each table word in both links, including its addend.
                    for k,tag,a in struct.iter_unpack('<QQq',data[0][reltab[4]:reltab[4]+reltab[5]]):
                        _,_,_,sidx,sv,_=struct.unpack_from('<IBBHQQ',data[0],sym[4]+(tag>>32)*sym[9]);sh=struct.unpack_from('<IIQQQQIIQQ',data[0],table+sidx*stride)
                        require(tag&0xffffffff==2 and sh==sections[0]['.text'] and 0<=k<=len(linked)-4,'unsupported table relocation')
                        target=starts[j][0]-starts[0][0]+sv+a
                        require(struct.unpack_from('<i',linked,k)[0]==target-(base+k),'different jump table entry')
                        linked[k:k+4]=original[k:k+4]
                require(linked==original,'linked constant bytes differ')
                addresses.append(base)
            records.append({'offset':off,'type':'R_X86_64_PC32','addend':addend,'original_section_sha256':hashlib.sha256(original).hexdigest(),'bytes':len(original),'main_section_base':addresses[0],'probe_section_base':addresses[1]})
            for b in code:b[off:off+4]=b'\x00'*4
    require(code[0]==code[1]==code[2], 'difference outside verified constant relocations')
    return starts[2][0],records

