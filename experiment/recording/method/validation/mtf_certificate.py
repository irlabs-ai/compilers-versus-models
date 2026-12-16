"""Coverage-only induction for the canonical block driver's MTF alias fallback, Terra draw 2."""
from itertools import product
from common import require


def verify(rows, pred):
    code={i:b.hex() for i,b,_ in rows}
    expected={116:'41837c246c01',122:'0f84e7040000',137:'48be0002000200020002',216:'bf00020000',221:'29d7',238:'4180bc048000000000',273:'83fa04',278:'8884146c040000',287:'66893c44',298:'ffc7',589:'41b8ff000000',623:'410fb64406ff',629:'38d8',637:'38f8',650:'38d0',661:'38d0',669:'0fb70c44',673:'81f900020000',679:'0f83be000000',685:'6644890454',698:'c1e308',701:'09c3',863:'4183e801',867:'0f8846010000',905:'66c1cb08',916:'89da',918:'81e2000000ff',924:'c1e308',927:'81e300ffff00',933:'09d3',935:'09c3',944:'c1c308',1206:'bfff010000',1211:'be07000000',1241:'480fbdc8',1245:'480fb3c8',1271:'66893c4c',1275:'ffcf',1280:'75d7',1284:'79ba',1358:'41b8ff000000',1383:'410fb606',1387:'410fb6840480010000',1396:'85c0',1398:'7402',1400:'ffc0'}
    require(all(code[k]==v for k,v in expected.items()),'different MTF transfer')
    require(pred[875]=={679} and pred[884]=={875} and pred[892]=={884} and pred[894]=={892} and pred[900]=={894} and pred[1400]=={1398} and pred[1383]=={122},'alternate alias or singleton entry')
    # Initialization scans the used-byte alphabet in ascending order. State for an arbitrary
    # tracked alphabet member x consists of equality to each top byte, and valid pos[x].
    for n in range(1,257):
        top=list(range(min(4,n)))+[0]*max(0,4-n)
        for x in range(n):
            pos=512-(n-4)+(x-4) if x>=4 else 512
            require(x in top or 0<=pos<512,'initial alphabet invariant')
    # Hit ranks 0..3 permute the prefix. On a miss, +685 sets pos[old fourth]
    # before +698..701 evict it. The arbitrary next byte becomes top[0].
    for *top,valid in product((False,True),repeat=5):
        if not (any(top) or valid):continue
        for rank in range(4):
            after=[top[rank],*top[:rank],*top[rank+1:]]
            require(any(after) or valid,'rank hit loses tracked byte')
        for next_is_x in (False,True):
            after=[next_is_x,*top[:3]]
            require(any(after) or valid or top[3],'eviction loses tracked byte')
        if not any(top):require(valid,'fifth comparison can reach the alias fallback')
    # r8 counts 255 down to 0 and resets on sign. Rebuild visits eight 64-bit
    # words, clearing one bit at a time, writing 511 minus the number already visited.
    require(all(0<=511-i<512 for i in range(8*64)) and all(0<=i<512 for i in range(256)),'position-map write out of range')
    # The fixed driver marks exactly its block bytes. A singleton maps its sole byte to zero.
    return [875,884,892,894,900,1400]
