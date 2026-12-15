"""pdbmini - minimal MSF/PDB reader (ctypes only).

只實作 delink pe-split 需要的部份:
  * MSF 7.00 容器 (stream directory)
  * DBI stream: module 列表 / section contribution / section header
  * 符號: S_PUB32 (public), 以及 module stream 裡的 S_LPROC32/S_GPROC32/S_LDATA32/S_GDATA32/S_THUNK32...
若手上有 purelypdb, 可以只替換 `PDB` 類別的 5 個屬性(見 class 內說明)。
"""
import ctypes as C
from ctypes import c_char, c_uint, c_ushort, c_short, c_int, c_ubyte


class MSFSuperBlock(C.Structure):
	_pack_ = 1
	_fields_ = [('magic', c_char * 0x20), 
	('BlockSize', c_uint), ('FreeBlockMapBlock', c_uint),('NumBlocks', c_uint), ('NumDirectoryBytes', c_uint), 
	('Unknown', c_uint),('BlockMapAddr', c_uint)]


class DBIHeader(C.Structure):
	_pack_ = 1
	_fields_ = [('VersionSignature', c_int), ('VersionHeader', c_uint), ('Age', c_uint),('GlobalStreamIndex', c_ushort), ('BuildNumber', c_ushort),
	('PublicStreamIndex', c_ushort), ('PdbDllVersion', c_ushort),('SymRecordStream', c_ushort), ('PdbDllRbld', c_ushort),('ModInfoSize', c_int), ('SectionContributionSize', c_int),
	('SectionMapSize', c_int), ('SourceInfoSize', c_int),('TypeServerMapSize', c_int), ('MFCTypeServerIndex', c_uint),
	('OptionalDbgHeaderSize', c_int), ('ECSubstreamSize', c_int),('Flags', c_ushort), ('Machine', c_ushort), ('Padding', c_uint)]


class SectionContrib(C.Structure):		# SC40 / SC (28 bytes), V2 adds 2 CRCs #len=1c
	_pack_ = 1
	_fields_ = [('Section', c_ushort), ('Padding1', c_ushort), ('Offset', c_int), ('Size', c_int),
('Characteristics', c_uint), ('ModuleIndex', c_ushort), ('Padding2', c_ushort),('DataCrc', c_uint), ('RelocCrc', c_uint)]
	def dk(s):
		return {'ISect':s.Section,'Offset':s.Offset,'Size':s.Size,'Characteristics':s.Characteristics,'Imod':s.ModuleIndex,'DataCrc':s.DataCrc,'RelocCrc':s.RelocCrc,'ISectCoff':s.Padding1}
	def __str__(s):
		return str(s.dk())

class ModInfoFixed(C.Structure):	#len=40
	_pack_ = 1
	_fields_ = [('Unused1', c_uint), ('SC', SectionContrib), 
('Flags', c_ushort),('ModuleSymStream', c_ushort), ('SymByteSize', c_uint), ('C11ByteSize', c_uint),('C13ByteSize', c_uint),
('SourceFileCount', c_ushort), ('Padding', c_ushort),('Unused2', c_uint), ('SourceFileNameIndex', c_uint), ('PdbFilePathNameIndex', c_uint)]


class ImageSectionHeader(C.Structure):
	_pack_ = 1
	_fields_ = [('Name', c_ubyte * 8), ('VirtualSize', c_uint), ('VirtualAddress', c_uint),
				('SizeOfRawData', c_uint), ('PointerToRawData', c_uint), ('PtrReloc', c_uint),
				('PtrLine', c_uint), ('nReloc', c_ushort), ('nLine', c_ushort),
				('Characteristics', c_uint)]

	@property
	def name(self):
		return bytes(self.Name).split(b'\0')[0].decode('latin1')
	def dk(s):
		return {'Name':s.name,'VirtualSize':s.VirtualSize,'VirtualAddress':s.VirtualAddress,'SizeOfRawData':s.SizeOfRawData,
		'PointerToRawData':s.PointerToRawData,'PointerToRelocations':s.PtrReloc,'PointerToLinenumbers':s.PtrLine,
		'NumberOfRelocations':s.nReloc,'NumberOfLinenumbers':s.nLine,'Characteristics':s.Characteristics}
	def __str__(s):
		return str(s.dk())

class RecHdr(C.Structure):
	_pack_ = 1
	_fields_ = [('Len', c_ushort), ('Kind', c_ushort)]


class Pub32(C.Structure):
	_pack_ = 1
	_fields_ = [('Flags', c_uint), ('Offset', c_uint), ('Segment', c_ushort)]   # + name


class ProcSym(C.Structure):				 # S_GPROC32 / S_LPROC32 / *_ID
	_pack_ = 1
	_fields_ = [('Parent', c_uint), ('End', c_uint), ('Next', c_uint), ('CodeSize', c_uint),
				('DbgStart', c_uint), ('DbgEnd', c_uint), ('TypeIndex', c_uint),
				('Offset', c_uint), ('Segment', c_ushort), ('Flags', c_ubyte)]  # + name


class DataSym(C.Structure):				 # S_LDATA32 / S_GDATA32 / S_LMANDATA...
	_pack_ = 1
	_fields_ = [('TypeIndex', c_uint), ('Offset', c_uint), ('Segment', c_ushort)]  # + name


class ThunkSym(C.Structure):
	_pack_ = 1
	_fields_ = [('Parent', c_uint), ('End', c_uint), ('Next', c_uint), ('Offset', c_uint),
				('Segment', c_ushort), ('Length', c_ushort), ('Ord', c_ubyte)]  # + name


S_PUB32 = 0x110E
S_LPROC32, S_GPROC32 = 0x110F, 0x1110
S_LPROC32_ID, S_GPROC32_ID = 0x1146, 0x1147
S_LDATA32, S_GDATA32 = 0x110C, 0x110D
S_LMANDATA, S_GMANDATA = 0x111C, 0x111D
S_THUNK32 = 0x1102
S_LABEL32 = 0x1105

PUB_CODE, PUB_FUNCTION = 1, 2


class Module:
	def __init__(self, idx, name, objname, info):
		self.index = idx
		self.name = name			  # 'd:\\...\\foo.obj' or 'KERNEL32.dll'
		self.objname = objname		# lib / obj path
		self.sym_stream = info.ModuleSymStream
		self.sym_size = info.SymByteSize
		self.c11_size = info.C11ByteSize
		self.c13_size = info.C13ByteSize
		self.sc = info.SC
		self.procs = []			   # (isect, off, size, name, is_global)
		self.datas = []			   # (isect, off, name, is_global)
		self.is_lkr=name.startswith('Import:')
	def __getstate__(self):
		ss = self.__dict__.copy()
		del ss['sc']
		return ss
	def get_rdst(s,pdb):
		if s.is_lkr: return pdb.lnkr
		return s
	def dk(s):
		rrc=[]
		ret={'Module':s.name,'ObjFile':s.objname,'Modi':{'Records':rrc,'Signature':4}}
		for sec, off, size, name, is_glob in s.procs:
			rrc.append({'Kind':'S_GPROC32' if is_glob else 'S_LPROC32', 'ProcSym':{'Segment':sec,'Offset':off,'CodeSize':size,'DisplayName':name,'DbgEnd':61,'DbgStart':6,'FunctionType':0x129a,'PtrParent':0,'PtrNext':0,'PtrEnd':0,'Flags':[]}})
		for sec, off, name, is_glob in s.datas:
			rrc.append({'Kind':'S_GDATA32' if is_glob else 'S_LDATA32', 'S_GDATA32':{'Segment':sec,'Offset':off,'DisplayName':name,'Type':0x122f}})
		return ret


class Pub:
	__slots__ = ('name', 'sec', 'off', 'flags','kind')

	def __init__(self, name, sec, off, flags,kind):
		self.name, self.sec, self.off, self.flags,self.kind = name, sec, off, flags,kind

	@property
	def is_func(self):
		return bool(self.flags & (PUB_CODE | PUB_FUNCTION))
	def st1(self,baddr=0x1000):
		return '%d_%X'%(self.sec,self.off+baddr),self.name
	def __str__(self):
		return '%s=%s'%self.st1()

bMSFsig=b'Microsoft C/C++ MSF 7.00'
def ppdbload(path):
	with open(path, 'rb') as f:
		data=f.read()
	if data[:0x18]!=bMSFsig:
		import lzma
		data=lzma.decompress(data)
	return bytearray(data)

class PDB:
	"""屬性:  .modules  .contribs  .sections  .publics   (換成 purelypdb 時只要填這四個)"""

	def __init__(self, path):
		self._d = ppdbload(path)
		sb = MSFSuperBlock.from_buffer(self._d)
		#if not bytes(sb.magic).startswith(bMSFsig):
		#	raise ValueError('not a MSF 7.00 pdb')
		self.bs = bs = sb.BlockSize
		nd = (sb.NumDirectoryBytes + bs - 1) // bs
		mp = (c_uint * nd).from_buffer(self._d, sb.BlockMapAddr * bs)
		raw = b''.join(self._d[b * bs:(b + 1) * bs] for b in mp)[:sb.NumDirectoryBytes]
		u = (c_uint * (len(raw) // 4)).from_buffer(raw)
		ns = u[0]
		sizes = list(u[1:1 + ns])
		p = 1 + ns
		self._sizes, self._blocks = [], []
		for s in sizes:
			if s == 0xFFFFFFFF:
				s = 0
			self._sizes.append(s)
			n = (s + bs - 1) // bs
			self._blocks.append(list(u[p:p + n]))
			p += n
		self.publics2 = []
		self._parse_dbi()
		self._parse_publics()
		self._parse_module_syms()

	def __getstate__(self):
		ss = self.__dict__.copy()
		del ss['_d'],ss['publics2'],ss['_sizes'],ss['_blocks'] ,ss['contribs'],ss['sections'],ss['modules'],ss['dbi_header']
		return ss
	# ---------------------------------------------------------------- streams
	def stream(self, i):
		if i == 0xFFFF or i >= len(self._sizes):
			return b''
		bs = self.bs
		return b''.join(self._d[b * bs:(b + 1) * bs] for b in self._blocks[i])[:self._sizes[i]]

	@staticmethod
	def _cstr(buf, off):
		e = buf.index(b'\0', off)
		return buf[off:e].decode('utf-8', 'replace'), e + 1

	# -------------------------------------------------------------------- DBI
	def _parse_dbi(self):
		dbi = self.stream(3)
		h = DBIHeader.from_buffer(dbi)
		self.dbi_header = h
		self.machine = h.Machine
		off = C.sizeof(DBIHeader)
		end = off + h.ModInfoSize
		self.modules = []
		while off < end:
			fx = ModInfoFixed.from_buffer(dbi, off)
			o = off + C.sizeof(ModInfoFixed)
			name, o = self._cstr(dbi, o)
			obj, o = self._cstr(dbi, o)
			muu=Module(len(self.modules), name, obj, fx)
			self.modules.append(muu)
			if name == '* Linker *': self.lnkr=muu
			off = (o + 3) & ~3
		# section contributions
		sc_off = end
		ver = C.c_uint.from_buffer(dbi, sc_off).value
		sc_off += 4
		esz = 28 if ver == 0xF12EBA2D else 32
		n = (h.SectionContributionSize - 4) // esz
		self.contribs = []
		for i in range(n):
			raw = dbi[sc_off + i * esz: sc_off + (i + 1) * esz].ljust(32, b'\0')
			self.contribs.append(SectionContrib.from_buffer(raw))
		# optional debug header -> section headers
		dbg = 64 + h.ModInfoSize + h.SectionContributionSize + h.SectionMapSize + \
			h.SourceInfoSize + h.TypeServerMapSize + h.ECSubstreamSize
		idx = (c_ushort * 11).from_buffer(dbi, dbg)
		sh = self.stream(idx[5]) or self.stream(idx[10])
		n = len(sh) // C.sizeof(ImageSectionHeader)
		self.sections = [ImageSectionHeader.from_buffer(sh, k * 40) for k in range(n)]

	# ------------------------------------------------------------------ syms
	def _parse_publics(self):
		recs = self.stream(self.dbi_header.SymRecordStream)
		self.publics = []
		o, n = 0, len(recs)
		hs, ps = C.sizeof(RecHdr), C.sizeof(Pub32)
		while o + hs <= n:
			h = RecHdr.from_buffer(recs, o)
			if h.Len < 2:
				break
			if h.Kind == S_PUB32:
				p = Pub32.from_buffer(recs, o + hs)
				nm = recs[o + hs + ps:o + 2 + h.Len].split(b'\0')[0].decode('utf-8', 'replace')
				self.publics.append(Pub(nm, p.Segment, p.Offset, p.Flags,h.Kind))
			o += 2 + h.Len

	def _parse_module_syms(self):
		hs = C.sizeof(RecHdr)
		for m in self.modules:
			if m.sym_stream == 0xFFFF or m.sym_size <= 4:
				continue
			s = self.stream(m.sym_stream)[:m.sym_size]
			o = 4					  # skip signature
			while o + hs <= len(s):
				h = RecHdr.from_buffer(s, o)
				if h.Len < 2:
					break
				b = o + hs
				k = h.Kind
				if k in (S_LPROC32, S_GPROC32, S_LPROC32_ID, S_GPROC32_ID):
					p = ProcSym.from_buffer(s, b)
					nm = s[b + C.sizeof(ProcSym):o + 2 + h.Len].split(b'\0')[0].decode('utf-8', 'replace'); #print(nm)
					ppoo=Pub(nm, p.Segment, p.Offset, 0,h.Kind)
					#self.publics.append(ppoo)
					self.publics2.append(ppoo)
					m.procs.append((p.Segment, p.Offset, p.CodeSize, nm, k in (S_GPROC32, S_GPROC32_ID)))
				elif k in (S_LDATA32, S_GDATA32, S_LMANDATA, S_GMANDATA):
					p = DataSym.from_buffer(s, b)
					nm = s[b + C.sizeof(DataSym):o + 2 + h.Len].split(b'\0')[0].decode('utf-8', 'replace')
					m.datas.append((p.Segment, p.Offset, nm, k in (S_GDATA32, S_GMANDATA)))
				o += 2 + h.Len

	# ------------------------------------------------------- cpp stubs helpers
	def module_bytes(self, m):
		if m.sym_stream == 0xFFFF:
			return b''
		return self.stream(m.sym_stream)

	def module_c13(self, m):
		raw = self.module_bytes(m)
		start = m.sym_size + (m.c11_size or 0)
		end = start + (m.c13_size or 0)
		if start >= len(raw) or end <= start:
			return b''
		return raw[start:end]

	def named_streams(self):
		if hasattr(self, '_named'):
			return self._named
		info = self.stream(1)
		if len(info) < 32:
			self._named = {}
			return self._named
		import struct
		names_size = struct.unpack_from('<I', info, 28)[0]
		names_off = 32
		names = info[names_off:names_off + names_size]
		o = names_off + names_size
		if o + 12 > len(info):
			self._named = {}
			return self._named
		count, _esz, ok_words = struct.unpack_from('<III', info, o)
		o += 12 + ok_words * 4
		if o + 4 > len(info):
			self._named = {}
			return self._named
		deleted_words = struct.unpack_from('<I', info, o)[0]
		o += 4 + deleted_words * 4
		named = {}
		for _ in range(count):
			if o + 8 > len(info):
				break
			noff, sid = struct.unpack_from('<II', info, o)
			o += 8
			if noff >= len(names):
				continue
			e = names.find(b'\0', noff)
			if e < 0:
				e = len(names)
			named[names[noff:e].decode('latin1', 'replace')] = sid
		self._named = named
		return named

	def string_at(self, offset):
		"""Global PDB string table (/names). `offset` is a StringRef into the name buffer."""
		if not hasattr(self, '_strblob'):
			streams = self.named_streams()
			sid = streams.get('/names')
			blob = b''
			if sid is not None:
				st = self.stream(sid)
				if len(st) >= 12:
					import struct
					magic, _hv, nsz = struct.unpack_from('<III', st, 0)
					if magic == 0xEFFEEFFE:
						blob = st[12:12 + nsz]
			self._strblob = blob
		blob = self._strblob
		if offset < 0 or offset >= len(blob):
			return ''
		e = blob.find(b'\0', offset)
		if e < 0:
			e = len(blob)
		return blob[offset:e].decode('utf-8', 'replace')
	def ppub_dk(s,offp=0x400,sec=1):
		pu=s.publics
		ret=dict()
		for pp in pu:
			if pp.sec==sec: ret[pp.off+offp]=pp.name
		return ret
		
	def ppub(self):
		pu=self.publics
		tx=[]
		from Demangler import dmg
		for pp in pu:
			tx.append(dmg(pp.st1()))
		tx.sort()
		with open('symlg.txt','a') as f:
			#f.write('\n\t'+syms+'\n')
			f.write('\n'.join(tx))
	def getmod1(s,tgt,k):
		mx=None
		for m in s.modules:
			if tgt in m.name:
				mx=m; break;
		if not mx: return None,[]
		ydx=mx.index
		cont=[]
		for kon in s.contribs:
			if kon.ModuleIndex == ydx: kon.ModuleIndex=k; cont.append(kon.dk())
		return mx.dk(), cont
	def getmod(s,tgt,rt_dbi):
		rmod=[]; rkont=[]
		k=0
		for tg in tgt:
			rmm,rkk=s.getmod1(tg,k)
			if rmm: rmod.append(rmm); rkont+=rkk; k+=1;
		rk2={'Version':'Ver60','Items':rkont}
		rt_dbi['Modules']=rmod; rt_dbi['SectionContribs']=rk2;
		return rt_dbi

idsyl=dict()
kdplim=100
def issimp(obj):
	tpset=set()
	for v in obj:
		if v: tpset.add(type(v))
	for tp in tpset:
		if tp not in (str,int,float,bool): return False
	return True

def dumpstr(obj,pha,mode='wt'):
	os.makedirs(pha); os.rmdir(pha)
	with open(pha,mode) as f: f.write(obj)

def lnkrl(thisid,pha):
	os.makedirs(pha); os.rmdir(pha)
	gd,tp=idsyl[thisid]
	if tp==-1: os.link(gd,pha)
	else:
		rlpa=os.path.relpath(gd,pha)[3:]
		if len(rlpa)<tp: os.symlink(rlpa,pha,target_is_directory=os.path.isdir(gd))
		else: return False
	return True

def dumpdk(obj,pha):
	pha+='[v'
	ott=str(obj)
	thisid=hash(ott)
	if thisid in idsyl:
		os.makedirs(pha); os.rmdir(pha)
		gd,stll=idsyl[thisid]
		rlpa=os.path.relpath(gd,pha)[3:]
		if len(rlpa)<stll: os.symlink(rlpa,pha); return
	idsyl[thisid]=(pha,len(ott))
	dumpstr(ott,pha)

import os
def kdp(obj,pha,thisid=0):
	if not thisid: thisid=id(obj)
	if thisid in idsyl:
		if lnkrl(thisid,pha): return
	if isinstance(obj,dict):
		idsyl[thisid]=(pha,0)
		if issimp(obj.values()): dumpdk(obj,pha+'[d'); return
		for ky in obj: kdp(obj[ky],pha+'/'+str(ky))

	elif isinstance(obj,(list,tuple)):
		idsyl[thisid]=(pha,0)
		if issimp(obj): dumpdk(obj,pha+'[z'); return
		k=0
		for itm in obj[:kdplim]: kdp(itm,pha+'/[%x'%k);k+=1
	elif isinstance(obj,(str,int,float)):
		stt=str(obj)
		idsyl[thisid]=(pha,len(stt))
		dumpstr(stt,pha)
	elif isinstance(obj,(bytes,bytearray,memoryview)):
		idsyl[thisid]=(pha,-1)
		dumpstr(obj,pha,'wb')
	else:
		dkk=obj.__getstate__()
		if not dkk: dkk=str(obj)
		elif isinstance(dkk,tuple): slots__,dkk=dkk
		kdp(dkk,pha,thisid)
		

def kdp_path(obj,pha,ppa):
	thisid=id(obj)
	ppa=ppa.replace('\\','/'); pp=ppa.split('/')
	for v in pp:
		if v.startswith('['): v=int(v[1:])
		if not isinstance(obj,(dict,list)): obj=obj.__getstate__()
		obj=obj[v]
		thisid=id(obj)
	kdp(obj,pha+'/'+ppa,thisid)