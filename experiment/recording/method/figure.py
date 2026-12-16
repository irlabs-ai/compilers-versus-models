"""Draw the nine footprint-versus-runtime panels from the archived arm table."""
import argparse
import csv
from pathlib import Path
from archive import ROOT


def draw(table,out):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    from measurements import DISPLAY
    with table.open() as f:rows=list(csv.DictReader(f))
    styles={'O0':('#5c636d','s'),'O1':('#7399ac','v'),'O2':('#24835d','^'),'O3':('#ae5026','o'),'O3.scoped':('#9062a6','D'),'sol':('#214ca3','P'),'terra':('#b43860','X')}
    styles.update({'sol-bare':('#214ca3','o'), 'sol-production':('#214ca3','P'),
                   'terra-bare':('#b43860','v'), 'terra-production':('#b43860','X')})
    fig,axes=plt.subplots(3,3,figsize=(11.6,8.8),layout='constrained');labels=set()
    for ax,(name,title) in zip(axes.flat,DISPLAY.items()):
        for row in rows:
            if row['workload']!=name or not row['held_ms'] or not row['footprint_bytes']:continue
            label=row['variant'].rsplit('-',1)[0];color,marker=styles[label];labels.add(label)
            x=int(row['footprint_bytes']);y=float(row['held_ms']);lo=float(row['held_lo95_ms']);hi=float(row['held_hi95_ms']);face=color if row['status'] in ('compiler control','verified','conformant') else 'none'
            ax.errorbar(x,y,yerr=[[max(0,y-lo)],[max(0,hi-y)]],fmt=marker,ms=7,color=color,mec=color,mfc=face,capsize=2.5,elinewidth=1.25,alpha=.88)
        ax.set_title(title,loc='left',fontsize=12,weight='semibold');ax.grid(axis='y',color='#e1e5e8',linewidth=.7);ax.set_axisbelow(True);ax.spines[['top','right']].set_visible(False);ax.margins(x=.16,y=.19);ax.tick_params(labelsize=9)
    handles=[Line2D([],[],marker=marker,linestyle='none',color=color,label={'O3.scoped':'O3 scalar'}.get(a,a)) for a,(color,marker) in styles.items() if a in labels]
    if any(r['status'] not in ('verified','conformant','compiler control') and r.get('held_ms') for r in rows):
        handles.append(Line2D([],[],marker='o',markerfacecolor='none',markeredgecolor='#565b60',linestyle='none',label='Verification open or failed'))
    fig.legend(handles=handles,loc='outside upper center',ncol=min(len(handles),8),frameon=False,fontsize=9);fig.supxlabel('Eligible routine footprint (linked code + read-only data, bytes)',fontsize=12);fig.supylabel('Held-out process runtime (ms, lower is faster)',fontsize=12)
    out.parent.mkdir(exist_ok=True,parents=True);fig.savefig(out,dpi=190,metadata={'Software':'Matplotlib'});plt.close(fig)

