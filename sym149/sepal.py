viz='''#'''.replace(',','\t').split('\n')

dname={'y':'Microsoft.CognitiveServices.Speech.extension.embedded.tts.dll_o'}
ckpoz={'y':0x2DFDD8} #2DFDD8-1A5E0F-c00	#fileo=2DE9D8
dbin={}
def binld(sg):
	with open(dname[sg],'rb') as f:
		dbin[sg]=memoryview(bytearray(f.read()))
		
def binsv(sg):
	with open(dname[sg]+'_','wb') as f:
		f.write(dbin[sg])



sizy=0x5C1C20

def kolekt():
	k=0; rt=dict()
	for li in viz:
		if li[0]=='#':
			k+=1
			for ky in rt:
				zet=rt[ky]
				if zet[-1]!=0: zet.append(0)
			rt[li+'=>%d'%k]=[0]
			continue
		kaller,kall=li.split('->')
		if kaller in rt: rt[kaller].append(kall)
		else: rt[kaller]=[kall]
	for ky in rt:
		print(ky,end=':'); print(rt[ky])

ptdk={
0x9A700:0xeb,(0x2D1DF4,0x2D170d):0xd0,(0xD100E,0xD11E2):0x2000,0x2D19CD:'ffd090',
0x9AB80:'33C083E805C3',0x9AECC:'4A8D04025348BB66666666666666664833D248391C107407FFC283FA207CF34101d55BB001C390'
}

def pt_bytes(bb,addr,pat): bb[addr:addr+len(pat)]=pat;
def pt_1byte(bb,addr,pat): bb[addr]=pat;
def pt_2byte(bb,addr,pat): bff=(c_ushort*1).from_buffer(bb,addr); bff[0]=pat
def pt_4byte(bb,addr,pat): bff=(c_uint*1).from_buffer(bb,addr); bff[0]=pat

from ctypes import *
def patbydk(e=0):
	if e: return
	bb=dbin['y']
	for addr in ptdk:
		pat=ptdk[addr]; ptfunc=pt_1byte
		if isinstance(pat,str): pat=bytes.fromhex(pat); ptfunc=pt_bytes;
		else:
			if pat < 0x100: ptfunc=pt_1byte
			elif pat < 0x10000: ptfunc=pt_2byte
			else: ptfunc=pt_4byte
		if isinstance(addr,tuple):
			for addr0 in addr: ptfunc(bb,addr0,pat)
		else: ptfunc(bb,addr,pat)
	return


def prc_0(bb,addr,dadr,cjsig,li):
	return
	
def prc_x5ff(bb,addr,dadr,cjsig,li):
	if len(li) !=2: return;
	tpp=cjsig[0]
	if tpp == 0x15ff: cjsig[0]=0xe890
	elif tpp==0x25ff:
		cjsig2=(c_uint*1).from_buffer(bb,addr-7)
		tpp=cjsig2[0]&0xffffff;
		if tpp == 0x25ff48: cjsig2[0]=0xe99090
		else: cjsig[0]=0xe990
	dadr[0]=int(li[1],16)-addr
	
def prc_jkrax(bb,addr,dadr,cjsig,li):
	tpp=cjsig[0]
	if tpp == 0x15ff: cjsig[0]=0xd0ff
	elif tpp==0x25ff:
		cjsig2=(c_uint*1).from_buffer(bb,addr-7)
		tpp=cjsig2[0]&0xffffff;
		if tpp == 0x25ff48: cjsig2[0]=0x9090e0ff
		else: cjsig[0]=0x9090e0ff
	dadr[0]=0x90909090

#prc=[prc_x5ff,prc_jkrax][0]

def prk1(sg,addr,li,liz,prc):
	pzg=ckpoz[sg]
	if addr > pzg:
		print(liz); return;
	bb=dbin[sg]
	cjsig=(c_ushort*1).from_buffer(bb,addr-6)
	if cjsig[0] == 0x25ff: print(liz+'\t->j');	#ffe0909090
	elif cjsig[0] != 0x15ff: print(liz+'\t->notkq'); return;
	dadr=(c_int*1).from_buffer(bb,addr-4)
	if dadr[0]+addr+0xc00!=pzg:
		print(liz+'\t->kothr'); return;
	prc(bb,addr,dadr,cjsig,li)

def ckff15():
	binld('y'); patbydk(0)
	for liz in viz:
		if liz.startswith('#'):
			print(liz); continue
		li=liz.split('\t')
		sg=li[0][0]
		if sg == 'y':
			addr=int(li[0][1:],16)
			prk1(sg,addr,li,liz,prc_x5ff)
		else:
			adrz=li[1].split('.')
			for addr in adrz:
				addr=int(addr,16)
				prk1('y',addr,li,liz,prc_jkrax)
	binsv('y')
	return 'fin'
#input(ckff15())

def ldcsv(fna):
	with open(fna+'.csv','rt') as f:
		return f.read().replace(',','\t').split('\n')

def ldcsv_r(fna,spe='\n'):
	with open(fna+'.csv','rt') as f:
		return f.read().split(spe)

def cktp(addr,dkx,klk):
	if addr in dkx[0]: klk[0].append('0'+addr.upper()); return
	elif addr in dkx[1]: klk[2].append(addr.upper()); return
	klk[1].append(addr)

def rst1():
	dkx=[set(),set()]
	kliz=ldcsv('kot')	#('c149ind')
	for li in kliz:
		li=li.split('\t')
		vv=1
		if len(li)==2: vv=0
		dkx[vv].add(li[0][1:].lower())
	kliz=ldcsv('fg149to152')
	for li in kliz:
		if li.startswith('#'):
			print(li); continue
		li=li.split('\t')
		adrz=li[1].split('.')
		klk=[[],[],[]]
		for addr in adrz: cktp(addr,dkx,klk)
		klk=klk[0]+klk[1]+klk[2]
		li[1]='.'.join(klk)
		print('\t'.join(li))

def rst2():
	from ss.pdbmini import PDB
	import ss.msvcDemangler as dmgl
	binld('y'); bb=dbin['y'];
	pb=PDB('Microsoft.CognitiveServices.Speech.extension.embedded.tts.pdb')
	dk=pb.ppub_dk()
	klaz=ldcsv_r('0klaz')
	for liz in klaz:
		li=liz.split('\t')
		addr=int(li[1],16)-0x1400
		kot=int(li[2]); li[2]='^'
		if li[3]==li[4]: li[3]='/'
		adlx2=(c_uint*(kot*2)).from_buffer(bb,addr)
		fz=[]
		for i in range(kot):
			rvv=adlx2[i*2]-0x80000C00
			#print('\t\t%X'%rvv)
			sym=dk[rvv]
			dat=dmgl.DemangleData(sym, verbose=False)
			dmgl.symbol_demangle_reentrant(dat)
			frag=dat.CF
			argg=eval(str(dat.arguments))
			faz=[';','{}','','%X'%rvv]
			if frag: faz[0]=frag[0]+faz[0]; faz[2]=';'.join(frag[1:])
			if argg: faz[1]=';'.join(argg)
			#print(dat.history)
			fz.append('\t'.join(faz))
		
		li='\t'.join(li)
		print('\n'+li)
		print('\n'.join(fz))
		
def rst3():
	klaz=ldcsv_r('klaz','\n\n')
	for blo in klaz:
		bb=blo.split('\n')
		li=bb[0].split('\t')
		li[2]='^'
		bb[0]='\t'.join(li)
		print('\n'.join(bb),end='\n\n')
		
def rst4():
	binld('y'); binn=dbin['y'];
	klaz=ldcsv_r('klaz','\n\n')
	for blo in klaz:
		bb=blo.split('\n')
		li=bb[0].split('\t')
		addr=int(li[1],16)-0x1400
		kot=len(bb)-1
		adlx2=(c_uint*(kot*2)).from_buffer(binn,addr)
		for i in range(kot):
			rvv=adlx2[i*2]-0x80000C00
			bb[i+1]+='\t%X'%rvv
		print('')
		print('\n'.join(bb))
	
rst4()