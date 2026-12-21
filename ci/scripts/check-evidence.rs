#![forbid(unsafe_code)]
use std::collections::{BTreeSet,HashMap};
use std::env;
use std::fs;
use std::path::{Path,PathBuf};
fn root_from_file(p:&Path)->Option<PathBuf>{
let p=if p.is_absolute(){
p.to_path_buf()
}else{
env::current_dir().ok()?.join(p)
};
let dir=p.parent()?;
dir.parent()?.parent().map(Path::to_path_buf)
}
fn repo_root()->PathBuf{
if let Some(v)=env::var_os("JARVIS_REPO_ROOT"){
if!v.is_empty(){
return PathBuf::from(v);
}
}
if let Some(v)=env::var_os("RUST_SCRIPT_PATH"){
if!v.is_empty(){
if let Some(r)=root_from_file(Path::new(&v)){
return r;
}
}
}
let f=Path::new(file!());
if f.is_absolute(){
if let Some(dir)=f.parent(){
if let Some(p1)=dir.parent(){
if let Some(r)=p1.parent(){
return r.to_path_buf();
}
}
}
}
let cwd=env::current_dir().unwrap_or_else(|_|PathBuf::from("."));
for d in cwd.ancestors(){
if d.join(".git").exists()
||(d.join("ci/scripts").is_dir()&&d.join("Makefile").is_file())
{
return d.to_path_buf();
}
}
cwd
}
fn list_files(dir:&str,pre:&str,suf:&str)->Vec<String>{
let mut v=Vec::new();
if let Ok(rd)=fs::read_dir(dir){
for e in rd.flatten(){
if let Some(n)=e.file_name().to_str(){
if n.starts_with(pre)&&n.ends_with(suf){
v.push(format!("{}/{}",dir,n));
}
}
}
}
v.sort();
v
}
fn main(){
let root=repo_root();
let _=env::set_current_dir(&root);
let evidence=list_files("evidence","test-run-",".json");
let specs=list_files("specs","test-",".md");
if evidence.is_empty()||specs.is_empty(){
println!("FAIL: no evidence or spec files found");
std::process::exit(1);
}
let(ok,errors)=check(&evidence,&specs);
println!("ok={} errors={}",ok,errors.len());
for e in errors.iter().take(20){
println!("ERROR:{}",e);
}
if errors.is_empty(){
std::process::exit(0);
}
std::process::exit(1);
}
#[derive(Clone,Copy,Default)]
struct Fl{
m:bool,
i:bool,
}
#[derive(Clone)]
enum CItem{
Ch(char),
Range(char,char),
Esc(u8),
}
#[derive(Clone)]
struct Cl{
neg:bool,
items:Vec<CItem>,
}
#[derive(Clone)]
enum N{
Lit(char),
Any,
Cls(Cl),
Esc(u8),
Grp(usize,Vec<Vec<N>>),
Rep(Box<N>,usize,Option<usize>),
Bol,
Eol,
Wb,
}
struct Pr{
cs:Vec<char>,
p:usize,
ng:usize,
}
impl Pr{
fn peek(&self)->Option<char>{
self.cs.get(self.p).copied()
}
fn bump(&mut self)->Option<char>{
let c=self.peek()?;
self.p+=1;
Some(c)
}
fn alts(&mut self)->Vec<Vec<N>>{
let mut out=vec![self.seq()];
while self.peek()==Some('|'){
self.p+=1;
out.push(self.seq());
}
out
}
fn seq(&mut self)->Vec<N>{
let mut v=Vec::new();
while let Some(c)=self.peek(){
if c==')'||c=='|'{
break;
}
self.p+=1;
let atom=if c=='('{
if self.peek()==Some('?'){
self.p+=1;
let _=self.bump();
let a=self.alts();
if self.peek()==Some(')'){
self.p+=1;
}
N::Grp(0,a)
}else{
self.ng+=1;
let gid=self.ng;
let a=self.alts();
if self.peek()==Some(')'){
self.p+=1;
}
N::Grp(gid,a)
}
}else if c=='['{
self.cls()
}else if c=='\\'{
self.esc()
}else if c=='^'{
N::Bol
}else if c=='$'{
N::Eol
}else if c=='.'{
N::Any
}else{
N::Lit(c)
};
let mut node=atom;
match self.peek(){
Some('?')=>{
self.p+=1;
node=N::Rep(Box::new(node),0,Some(1));
}
Some('*')=>{
self.p+=1;
node=N::Rep(Box::new(node),0,None);
}
Some('+')=>{
self.p+=1;
node=N::Rep(Box::new(node),1,None);
}
Some('{')=>{
if let Some((lo,hi))=self.braces(){
node=N::Rep(Box::new(node),lo,hi);
}
}
_=>{}
}
v.push(node);
}
v
}
fn braces(&mut self)->Option<(usize,Option<usize>)>{
let save=self.p;
self.p+=1;
let mut n=0usize;
let mut any=false;
while let Some(c)=self.peek(){
if let Some(d)=c.to_digit(10){
n=n*10+d as usize;
any=true;
self.p+=1;
}else{
break;
}
}
if!any{
self.p=save;
return None;
}
match self.peek(){
Some('}')=>{
self.p+=1;
Some((n,Some(n)))
}
Some(',')=>{
self.p+=1;
let mut m=0usize;
let mut has=false;
while let Some(c)=self.peek(){
if let Some(d)=c.to_digit(10){
m=m*10+d as usize;
has=true;
self.p+=1;
}else{
break;
}
}
if self.peek()==Some('}'){
self.p+=1;
Some((n,if has{Some(m)}else{None}))
}else{
self.p=save;
None
}
}
_=>{
self.p=save;
None
}
}
}
fn esc(&mut self)->N{
let c=self.bump().unwrap_or('\\');
match c{
'd'|'D'|'s'|'S'|'w'|'W'=>N::Esc(c as u8),
'b'=>N::Wb,
'n'=>N::Lit('\n'),
't'=>N::Lit('\t'),
'r'=>N::Lit('\r'),
_=>N::Lit(c),
}
}
fn class_atom(&mut self)->CItem{
let c=self.bump().unwrap_or(']');
if c=='\\'{
let e=self.bump().unwrap_or('\\');
match e{
'd'|'D'|'s'|'S'|'w'|'W'=>CItem::Esc(e as u8),
'n'=>CItem::Ch('\n'),
't'=>CItem::Ch('\t'),
'r'=>CItem::Ch('\r'),
_=>CItem::Ch(e),
}
}else{
CItem::Ch(c)
}
}
fn cls(&mut self)->N{
let mut neg=false;
if self.peek()==Some('^'){
self.p+=1;
neg=true;
}
let mut items=Vec::new();
let mut first=true;
while let Some(c)=self.peek(){
if c==']'&&!first{
self.p+=1;
break;
}
first=false;
let item=self.class_atom();
if let CItem::Ch(a)=item{
if self.peek()==Some('-'){
if let Some(nc)=self.cs.get(self.p+1).copied(){
if nc!=']'{
self.p+=1;
let it2=self.class_atom();
match it2{
CItem::Ch(b)=>{
if a<=b{
items.push(CItem::Range(a,b));
}else{
items.push(CItem::Ch(a));
items.push(CItem::Ch('-'));
items.push(CItem::Ch(b));
}
}
other=>{
items.push(CItem::Ch(a));
items.push(CItem::Ch('-'));
items.push(other);
}
}
continue;
}
}
}
items.push(CItem::Ch(a));
}else{
items.push(item);
}
}
N::Cls(Cl{neg,items})
}
}
#[derive(Clone)]
enum Atom{
Lit(char),
Any,
Cls(Cl),
Esc(u8),
}
enum I{
A(Atom),
S(usize,bool),
Q(u8),
Sp(usize,usize),
J(usize),
M,
}
struct Re{
ng:usize,
ins:Vec<I>,
}
fn comp_alts(alts:&[Vec<N>],out:&mut Vec<I>){
if alts.is_empty(){
return;
}
if alts.len()==1{
comp_seq(&alts[0],out);
return;
}
let sp=out.len();
out.push(I::Sp(0,0));
let a0=out.len();
comp_seq(&alts[0],out);
let j=out.len();
out.push(I::J(0));
let a1=out.len();
out[sp]=I::Sp(a0,a1);
comp_alts(&alts[1..],out);
let end=out.len();
out[j]=I::J(end);
}
fn comp_seq(seq:&[N],out:&mut Vec<I>){
for n in seq{
comp_node(n,out);
}
}
fn comp_node(n:&N,out:&mut Vec<I>){
match n{
N::Lit(c)=>out.push(I::A(Atom::Lit(*c))),
N::Any=>out.push(I::A(Atom::Any)),
N::Cls(c)=>out.push(I::A(Atom::Cls(c.clone()))),
N::Esc(e)=>out.push(I::A(Atom::Esc(*e))),
N::Bol=>out.push(I::Q(0)),
N::Eol=>out.push(I::Q(1)),
N::Wb=>out.push(I::Q(2)),
N::Grp(g,alts)=>{
if*g>0{
out.push(I::S(*g,true));
}
comp_alts(alts,out);
if*g>0{
out.push(I::S(*g,false));
}
}
N::Rep(inner,mn,mx)=>comp_rep(inner,*mn,*mx,out),
}
}
fn comp_rep(inner:&N,mn:usize,mx:Option<usize>,out:&mut Vec<I>){
match(mn,mx){
(0,Some(0))=>{}
(0,Some(1))=>{
let sp=out.len();
out.push(I::Sp(0,0));
let b=out.len();
comp_node(inner,out);
let a=out.len();
out[sp]=I::Sp(b,a);
}
(1,Some(1))=>comp_node(inner,out),
(0,None)=>{
let sp=out.len();
out.push(I::Sp(0,0));
let b=out.len();
comp_node(inner,out);
out.push(I::J(sp));
let a=out.len();
out[sp]=I::Sp(b,a);
}
(1,None)=>{
let b=out.len();
comp_node(inner,out);
let idx=out.len();
out.push(I::Sp(b,idx+1));
}
(m,None)=>{
let mut last=0;
for _ in 0..m{
last=out.len();
comp_node(inner,out);
}
let idx=out.len();
out.push(I::Sp(last,idx+1));
}
(m,Some(n))=>{
for _ in 0..m{
comp_node(inner,out);
}
if n>m{
let mut sps=Vec::new();
for _ in m..n{
let sp=out.len();
out.push(I::Sp(0,0));
let b=out.len();
comp_node(inner,out);
sps.push((sp,b));
}
let end=out.len();
for(sp,b)in sps{
out[sp]=I::Sp(b,end);
}
}
}
}
}
fn rx(pat:&str)->Re{
let mut pr=Pr{
cs:pat.chars().collect(),
p:0,
ng:0,
};
let alts=pr.alts();
let mut ins=Vec::new();
comp_alts(&alts,&mut ins);
ins.push(I::M);
Re{ng:pr.ng,ins}
}
fn cw(c:char)->bool{
c.is_alphanumeric()||c=='_'
}
fn ceq(a:char,b:char,ic:bool)->bool{
if a==b{
return true;
}
if!ic{
return false;
}
if a.is_ascii()&&b.is_ascii(){
a.eq_ignore_ascii_case(&b)
}else{
a.to_lowercase().eq(b.to_lowercase())
}
}
fn esc_m(e:u8,c:char)->bool{
let base=match e.to_ascii_lowercase(){
b'd'=>c.is_ascii_digit()||c.is_numeric(),
b's'=>c.is_whitespace(),
b'w'=>cw(c),
_=>false,
};
if e.is_ascii_uppercase(){
!base
}else{
base
}
}
fn cl_m(cl:&Cl,c:char,ic:bool)->bool{
let mut f=false;
for it in&cl.items{
let hit=match it{
CItem::Ch(x)=>ceq(c,*x,ic),
CItem::Range(a,b)=>{
if ic&&a.is_ascii()&&b.is_ascii()&&c.is_ascii(){
let lc=c.to_ascii_lowercase();
let la=a.to_ascii_lowercase();
let lb=b.to_ascii_lowercase();
if la<=lb{
lc>=la&&lc<=lb
}else{
c>=*a&&c<=*b
}
}else{
c>=*a&&c<=*b
}
}
CItem::Esc(e)=>esc_m(*e,c),
};
if hit{
f=true;
break;
}
}
if cl.neg{
!f
}else{
f
}
}
fn assert_ok(k:u8,cs:&[char],pos:usize,multiline:bool)->bool{
match k{
0=>pos==0||(multiline&&cs[pos-1]=='\n'),
1=>{
pos==cs.len()
||(multiline&&cs[pos]=='\n')
||(!multiline&&pos+1==cs.len()&&cs[pos]=='\n')
}
_=>{
let l=pos>0&&cw(cs[pos-1]);
let r=pos<cs.len()&&cw(cs[pos]);
l!=r
}
}
}
fn exec(
re:&Re,
cs:&[char],
fl:Fl,
mut pc:usize,
mut pos:usize,
caps:&mut[Option<(usize,usize)>],
)->Option<usize>{
loop{
match&re.ins[pc]{
I::M=>return Some(pos),
I::A(a)=>{
if pos>=cs.len(){
return None;
}
let ch=cs[pos];
let ok=match a{
Atom::Lit(x)=>ceq(ch,*x,fl.i),
Atom::Any=>ch!='\n',
Atom::Cls(c)=>cl_m(c,ch,fl.i),
Atom::Esc(e)=>esc_m(*e,ch),
};
if!ok{
return None;
}
pos+=1;
pc+=1;
}
I::Q(k)=>{
if!assert_ok(*k,cs,pos,fl.m){
return None;
}
pc+=1;
}
I::S(g,open)=>{
if*open{
caps[*g]=Some((pos,pos));
}else{
let st=caps[*g].map(|x|x.0).unwrap_or(pos);
caps[*g]=Some((st,pos));
}
pc+=1;
}
I::J(t)=>pc=*t,
I::Sp(a,b)=>{
let saved=caps.to_vec();
if let Some(e)=exec(re,cs,fl,*a,pos,caps){
return Some(e);
}
caps.copy_from_slice(&saved);
return exec(re,cs,fl,*b,pos,caps);
}
}
}
}
struct Mt{
s:usize,
e:usize,
g:Vec<Option<(usize,usize)>>,
}
fn find_at(re:&Re,cs:&[char],fl:Fl,start:usize)->Option<Mt>{
let mut caps=vec![None;re.ng+1];
let end=exec(re,cs,fl,0,start,&mut caps)?;
Some(Mt{
s:start,
e:end,
g:caps,
})
}
fn search_re(re:&Re,cs:&[char],fl:Fl,from:usize)->Option<Mt>{
for s in from..=cs.len(){
if let Some(m)=find_at(re,cs,fl,s){
return Some(m);
}
}
None
}
fn find_all(re:&Re,cs:&[char],fl:Fl)->Vec<Mt>{
let mut out=Vec::new();
let mut p=0;
while p<=cs.len(){
match search_re(re,cs,fl,p){
Some(m)=>{
p=if m.e==m.s{m.s+1}else{m.e};
out.push(m);
}
None=>break,
}
}
out
}
fn grp(cs:&[char],m:&Mt,i:usize)->Option<String>{
m.g.get(i).and_then(|x|*x).map(|(a,b)|cs[a..b].iter().collect())
}
fn cs_of(s:&str)->Vec<char>{
s.chars().collect()
}
fn has(pat:&str,s:&str,fl:Fl)->bool{
let re=rx(pat);
let cs=cs_of(s);
search_re(&re,&cs,fl,0).is_some()
}
fn py_lines(s:&str)->Vec<String>{
let cs=cs_of(s);
let mut out=Vec::new();
let mut start=0usize;
let mut i=0usize;
while i<cs.len(){
let c=cs[i];
let br=matches!(
c,
'\n'|'\r'|'\u{0b}'|'\u{0c}'|'\u{1c}'|'\u{1d}'|'\u{1e}'|'\u{85}'|'\u{2028}'|'\u{2029}'
);
if br{
out.push(cs[start..i].iter().collect());
if c=='\r'&&i+1<cs.len()&&cs[i+1]=='\n'{
i+=1;
}
i+=1;
start=i;
}else{
i+=1;
}
}
if start<cs.len(){
out.push(cs[start..].iter().collect());
}
out
}
#[derive(Clone)]
enum J{
Null,
Bool,
Int(i128),
Float,
Str(String),
Arr(Vec<J>),
Obj(Vec<(String,J)>),
}
impl J{
fn get(&self,k:&str)->Option<&J>{
if let J::Obj(v)=self{
for(a,b)in v.iter().rev(){
if a==k{
return Some(b);
}
}
}
None
}
}
struct Jp{
c:Vec<char>,
p:usize,
}
impl Jp{
fn ws(&mut self){
while let Some(x)=self.c.get(self.p){
if matches!(x,' '|'\n'|'\r'|'\t'){
self.p+=1;
}else{
break;
}
}
}
fn lit(&mut self,w:&str)->bool{
let wc:Vec<char> =w.chars().collect();
if self.c.len()>=self.p+wc.len()&&self.c[self.p..self.p+wc.len()]==wc[..]{
self.p+=wc.len();
true
}else{
false
}
}
fn hex4(&mut self)->Option<u32>{
let mut v=0u32;
for _ in 0..4{
let c=*self.c.get(self.p)?;
self.p+=1;
v=v*16+c.to_digit(16)?;
}
Some(v)
}
fn string(&mut self)->Option<String>{
if self.c.get(self.p)!=Some(&'"'){
return None;
}
self.p+=1;
let mut s=String::new();
loop{
let ch=*self.c.get(self.p)?;
self.p+=1;
match ch{
'"'=>return Some(s),
'\\'=>{
let e=*self.c.get(self.p)?;
self.p+=1;
match e{
'"'=>s.push('"'),
'\\'=>s.push('\\'),
'/'=>s.push('/'),
'b'=>s.push('\u{8}'),
'f'=>s.push('\u{c}'),
'n'=>s.push('\n'),
'r'=>s.push('\r'),
't'=>s.push('\t'),
'u'=>{
let hi=self.hex4()?;
if(0xD800..=0xDBFF).contains(&hi){
if self.c.get(self.p)==Some(&'\\')
&&self.c.get(self.p+1)==Some(&'u')
{
self.p+=2;
let lo=self.hex4()?;
if(0xDC00..=0xDFFF).contains(&lo){
let cp=0x10000+((hi-0xD800)<<10)+(lo-0xDC00);
s.push(char::from_u32(cp)?);
}else{
s.push('\u{FFFD}');
s.push(char::from_u32(lo).unwrap_or('\u{FFFD}'));
}
}else{
s.push('\u{FFFD}');
}
}else if(0xDC00..=0xDFFF).contains(&hi){
s.push('\u{FFFD}');
}else{
s.push(char::from_u32(hi)?);
}
}
_=>return None,
}
}
c if(c as u32)<0x20=>return None,
_=>s.push(ch),
}
}
}
fn num(&mut self)->Option<J>{
let st=self.p;
if self.c.get(self.p)==Some(&'-'){
self.p+=1;
}
let d=*self.c.get(self.p)?;
if d=='0'{
self.p+=1;
if self.c.get(self.p).map_or(false,|x|x.is_ascii_digit()){
return None;
}
}else if('1'..='9').contains(&d){
while self.c.get(self.p).map_or(false,|x|x.is_ascii_digit()){
self.p+=1;
}
}else{
return None;
}
let mut fl=false;
if self.c.get(self.p)==Some(&'.'){
fl=true;
self.p+=1;
let s=self.p;
while self.c.get(self.p).map_or(false,|x|x.is_ascii_digit()){
self.p+=1;
}
if self.p==s{
return None;
}
}
if matches!(self.c.get(self.p),Some('e'|'E')){
fl=true;
self.p+=1;
if matches!(self.c.get(self.p),Some('+'|'-')){
self.p+=1;
}
let s=self.p;
while self.c.get(self.p).map_or(false,|x|x.is_ascii_digit()){
self.p+=1;
}
if self.p==s{
return None;
}
}
if fl{
Some(J::Float)
}else{
let t:String=self.c[st..self.p].iter().collect();
match t.parse::<i128>(){
Ok(v)=>Some(J::Int(v)),
Err(_)=>Some(J::Float),
}
}
}
fn arr(&mut self)->Option<J>{
self.p+=1;
self.ws();
let mut v=Vec::new();
if self.c.get(self.p)==Some(&']'){
self.p+=1;
return Some(J::Arr(v));
}
loop{
v.push(self.val()?);
self.ws();
match*self.c.get(self.p)?{
','=>self.p+=1,
']'=>{
self.p+=1;
return Some(J::Arr(v));
}
_=>return None,
}
}
}
fn obj(&mut self)->Option<J>{
self.p+=1;
self.ws();
let mut v=Vec::new();
if self.c.get(self.p)==Some(&'}'){
self.p+=1;
return Some(J::Obj(v));
}
loop{
self.ws();
if self.c.get(self.p)!=Some(&'"'){
return None;
}
let k=self.string()?;
self.ws();
if self.c.get(self.p)!=Some(&':'){
return None;
}
self.p+=1;
let val=self.val()?;
v.push((k,val));
self.ws();
match*self.c.get(self.p)?{
','=>self.p+=1,
'}'=>{
self.p+=1;
return Some(J::Obj(v));
}
_=>return None,
}
}
}
fn val(&mut self)->Option<J>{
self.ws();
let x=*self.c.get(self.p)?;
match x{
'{'=>self.obj(),
'['=>self.arr(),
'"'=>self.string().map(J::Str),
't'=>{
if self.lit("true"){
Some(J::Bool)
}else{
None
}
}
'f'=>{
if self.lit("false"){
Some(J::Bool)
}else{
None
}
}
'n'=>{
if self.lit("null"){
Some(J::Null)
}else{
None
}
}
'N'=>{
if self.lit("NaN"){
Some(J::Float)
}else{
None
}
}
'I'=>{
if self.lit("Infinity"){
Some(J::Float)
}else{
None
}
}
'-'=>{
if self.lit("-Infinity"){
Some(J::Float)
}else{
self.num()
}
}
_=>self.num(),
}
}
}
fn parse_json(s:&str)->Option<J>{
let mut jp=Jp{
c:s.chars().collect(),
p:0,
};
let v=jp.val()?;
jp.ws();
if jp.p!=jp.c.len(){
return None;
}
Some(v)
}
fn sha256(data:&[u8])->String{
let k:[u32;64]=[
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,
0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,
0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,
0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,
0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,
0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,
0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,
0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,
0xc67178f2,
];
let mut h:[u32;8]=[
0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,
0x5be0cd19,
];
let mut msg=data.to_vec();
let bits=(data.len()as u64).wrapping_mul(8);
msg.push(0x80);
while msg.len()%64!=56{
msg.push(0);
}
msg.extend_from_slice(&bits.to_be_bytes());
for chunk in msg.chunks(64){
let mut w=[0u32;64];
for i in 0..16{
w[i]=u32::from_be_bytes([
chunk[i*4],
chunk[i*4+1],
chunk[i*4+2],
chunk[i*4+3],
]);
}
for i in 16..64{
let s0=w[i-15].rotate_right(7)
^w[i-15].rotate_right(18)
^(w[i-15]>>3);
let s1=w[i-2].rotate_right(17)
^w[i-2].rotate_right(19)
^(w[i-2]>>10);
w[i]=w[i-16]
.wrapping_add(s0)
.wrapping_add(w[i-7])
.wrapping_add(s1);
}
let mut v=h;
for i in 0..64{
let s1=v[4].rotate_right(6)^v[4].rotate_right(11)^v[4].rotate_right(25);
let ch=(v[4]&v[5])^((!v[4])&v[6]);
let t1=v[7]
.wrapping_add(s1)
.wrapping_add(ch)
.wrapping_add(k[i])
.wrapping_add(w[i]);
let s0=v[0].rotate_right(2)^v[0].rotate_right(13)^v[0].rotate_right(22);
let maj=(v[0]&v[1])^(v[0]&v[2])^(v[1]&v[2]);
let t2=s0.wrapping_add(maj);
v[7]=v[6];
v[6]=v[5];
v[5]=v[4];
v[4]=v[3].wrapping_add(t1);
v[3]=v[2];
v[2]=v[1];
v[1]=v[0];
v[0]=t1.wrapping_add(t2);
}
for i in 0..8{
h[i]=h[i].wrapping_add(v[i]);
}
}
let mut out=String::new();
for x in h{
out.push_str(&format!("{:08x}",x));
}
out
}
fn norm(p:&str)->String{
if p.is_empty(){
return ".".to_string();
}
let mut init=if p.starts_with('/'){1}else{0};
if p.starts_with("//")&&!p.starts_with("///"){
init=2;
}
let mut comps:Vec<&str> =Vec::new();
for c in p.split('/'){
if c.is_empty()||c=="."{
continue;
}
if c==".."{
if!comps.is_empty()&&comps.last()!=Some(&".."){
comps.pop();
}else if init==0{
comps.push("..");
}
}else{
comps.push(c);
}
}
let mut out=String::new();
if init>0{
for _ in 0..init{
out.push('/');
}
}
out.push_str(&comps.join("/"));
if out.is_empty(){
".".to_string()
}else{
out
}
}
fn split_path(p:&str)->(String,String){
match p.rfind('/'){
Some(i)=>{
let tail=p[i+1..].to_string();
let head=&p[..i+1];
let head=if head.chars().all(|c|c=='/'){
head
}else{
head.trim_end_matches('/')
};
(head.to_string(),tail)
}
None=>(String::new(),p.to_string()),
}
}
fn dirname(p:&str)->String{
split_path(p).0
}
fn basename(p:&str)->String{
split_path(p).1
}
fn join_path(base:&str,target:&str)->String{
if target.starts_with('/')||base.is_empty(){
target.to_string()
}else if base.ends_with('/'){
format!("{}{}",base,target)
}else{
format!("{}/{}",base,target)
}
}
fn unquote(s:&str)->String{
if!s.contains('%'){
return s.to_string();
}
let cs=cs_of(s);
let mut b=Vec::new();
let mut i=0usize;
while i<cs.len(){
let c=cs[i];
if c=='%'&&i+2<cs.len()&&cs[i+1].is_ascii_hexdigit()&&cs[i+2].is_ascii_hexdigit()
{
let h=cs[i+1].to_digit(16).unwrap_or(0);
let l=cs[i+2].to_digit(16).unwrap_or(0);
b.push((h*16+l)as u8);
i+=3;
continue;
}
let mut buf=[0u8;4];
b.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
i+=1;
}
String::from_utf8_lossy(&b).into_owned()
}
const DOCUMENT_TYPES:[&str;3]=[
"test-execution-log",
"test-result",
"test-summary-report",
];
const KW:[(&str,&str);16]=[
("BareJson",r"\bBareJson\b"),
("415",r"\b415\b"),
("413",r"\b413\b"),
("400",r"\b400\b"),
(
"no-leak",
r"rejection\s*文と入力本文バイトを[^\n]*出さない|no-?leak|非漏洩",
),
("invalid_input",r"error_kind\s*=\s*invalid_input"),
("field=body",r"field\s*=\s*body"),
("410",r"\b410\b"),
("APPROVAL_EXPIRED_BODY",r"\bAPPROVAL_EXPIRED_BODY\b"),
("HEALTH_OK_BODY",r"\bHEALTH_OK_BODY\b"),
("HEALTH_KILL_SWITCH_BODY",r"\bHEALTH_KILL_SWITCH_BODY\b"),
("HEALTH_NO_POLICY_BODY",r"\bHEALTH_NO_POLICY_BODY\b"),
(
"HEALTH_OPENCODE_UNAVAILABLE_BODY",
r"\bHEALTH_OPENCODE_UNAVAILABLE_BODY\b",
),
(
"HEALTH_STORE_UNAVAILABLE_BODY",
r"\bHEALTH_STORE_UNAVAILABLE_BODY\b",
),
(
"HEALTH_NO_UPSTREAM_BODY",
r"\bHEALTH_NO_UPSTREAM_BODY\b",
),
("fail-closed",r"fail-?closed"),
];
const NOTE_PAT:[(&str,&str);16]=[
("BareJson",r"\bBareJson\b"),
("415",r"\b415\b"),
("413",r"\b413\b"),
("400",r"\b400\b"),
(
"no-leak",
r"no-?leak|非漏洩|漏洩しな|rejection\s*文",
),
("invalid_input",r"invalid[_-]?input"),
("field=body",r"field\s*[=:]\s*body"),
("410",r"\b410\b|\bGone\b"),
(
"APPROVAL_EXPIRED_BODY",
r"APPROVAL_EXPIRED_BODY|approval\s+request\s+expired",
),
("HEALTH_OK_BODY",r"HEALTH_OK_BODY"),
("HEALTH_KILL_SWITCH_BODY",r"HEALTH_KILL_SWITCH_BODY"),
("HEALTH_NO_POLICY_BODY",r"HEALTH_NO_POLICY_BODY"),
(
"HEALTH_OPENCODE_UNAVAILABLE_BODY",
r"HEALTH_OPENCODE_UNAVAILABLE_BODY|opencode[_\s-]?unavailable",
),
(
"HEALTH_STORE_UNAVAILABLE_BODY",
r"HEALTH_STORE_UNAVAILABLE_BODY|store[_\s-]?unavailable",
),
(
"HEALTH_NO_UPSTREAM_BODY",
r"HEALTH_NO_UPSTREAM_BODY|no[_\s-]?upstream",
),
(
"fail-closed",
r"fail-?closed|fail\s+closed|停止側",
),
];
fn contract_keywords(text:&str)->[usize;16]{
let kws:Vec<Re> =KW.iter().map(|x|rx(x.1)).collect();
let marker=rx(
r"I61-A|I103-D|BareJson|error_kind\s*=\s*invalid_input|field\s*=\s*body|rejection\s*文と入力本文バイト",
);
let step=rx(r"^[ \t]*(?:Given|When|Then|And|But)\b");
let lines=py_lines(text);
let mut blocks:Vec<Vec<String>> =Vec::new();
let mut cur:Option<Vec<String>> =None;
for line in lines{
let st=line.trim();
if st.starts_with("```"){
if st.to_lowercase().starts_with("```gherkin"){
cur=Some(Vec::new());
}else if let Some(b)=cur.take(){
blocks.push(b);
}
continue;
}
if let Some(b)=cur.as_mut(){
b.push(line);
}
}
if let Some(b)=cur{
blocks.push(b);
}
let mut counts=[0usize;16];
for block in blocks{
let mut start=None;
for(i,line)in block.iter().enumerate(){
let cs=cs_of(line);
if search_re(&marker,&cs,Fl{m:false,i:true},0).is_some(){
start=Some(i);
break;
}
}
let Some(st)=start else{continue};
for line in&block[st..]{
let cs=cs_of(line);
let is_step=find_at(&step,&cs,Fl::default(),0).is_some();
let is_mark=search_re(&marker,&cs,Fl{m:false,i:true},0).is_some();
if!(is_step||is_mark){
continue;
}
for(j,kr)in kws.iter().enumerate(){
counts[j]+=find_all(kr,&cs,Fl{m:false,i:true}).len();
}
}
}
counts
}
fn note_counts(notes:&str)->[usize;16]{
let cs=cs_of(notes);
let mut counts=[0usize;16];
for(i,x)in NOTE_PAT.iter().enumerate(){
let re=rx(x.1);
counts[i]=find_all(&re,&cs,Fl{m:false,i:true}).len();
}
counts
}
fn rfc_ok(ts:&str)->bool{
let re=rx(
r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$",
);
let cs=cs_of(ts);
if find_at(&re,&cs,Fl::default(),0).map_or(true,|m|m.e!=cs.len()){
return false;
}
let mut t=ts.to_string();
if t.ends_with('Z')||t.ends_with('z'){
t.pop();
t.push_str("+00:00");
}
valid_dt(&t)
}
fn digits2(b:&[char],a:usize,n:usize)->Option<u32>{
let mut v=0u32;
for c in&b[a..a+n]{
if!c.is_ascii_digit(){
return None;
}
v=v*10+c.to_digit(10)?;
}
Some(v)
}
fn days_in_month(y:u32,m:u32)->u32{
match m{
1|3|5|7|8|10|12=>31,
4|6|9|11=>30,
2=>{
if(y%4==0&&y%100!=0)||y%400==0{
29
}else{
28
}
}
_=>0,
}
}
fn valid_dt(s:&str)->bool{
let b=cs_of(s);
if b.len()<25{
return false;
}
if b[4]!='-'||b[7]!='-'||(b[10]!='T'&&b[10]!='t'){
return false;
}
if b[13]!=':'||b[16]!=':'{
return false;
}
let year=match digits2(&b,0,4){
Some(x)=>x,
None=>return false,
};
let month=match digits2(&b,5,2){
Some(x)=>x,
None=>return false,
};
let day=match digits2(&b,8,2){
Some(x)=>x,
None=>return false,
};
let hour=match digits2(&b,11,2){
Some(x)=>x,
None=>return false,
};
let min=match digits2(&b,14,2){
Some(x)=>x,
None=>return false,
};
let sec=match digits2(&b,17,2){
Some(x)=>x,
None=>return false,
};
let mut i=19usize;
let mut frac_zero=true;
if i<b.len()&&b[i]=='.'{
i+=1;
let st=i;
while i<b.len()&&b[i].is_ascii_digit(){
i+=1;
}
if i==st{
return false;
}
for c in b[st..i].iter().take(6){
if*c!='0'{
frac_zero=false;
}
}
}
if i+6!=b.len(){
return false;
}
let sign=b[i];
if sign!='+'&&sign!='-'{
return false;
}
if b[i+3]!=':'{
return false;
}
let oh=match digits2(&b,i+1,2){
Some(x)=>x,
None=>return false,
};
let om=match digits2(&b,i+4,2){
Some(x)=>x,
None=>return false,
};
if year<1||year>9999||month<1||month>12{
return false;
}
if day<1||day>days_in_month(year,month){
return false;
}
if min>59||sec>59||hour>24{
return false;
}
if hour==24{
if min!=0||sec!=0||!frac_zero{
return false;
}
if year==9999&&month==12&&day==31{
return false;
}
}
if oh*60+om>=1440{
return false;
}
true
}
fn evidence_risk_ids(d:&J)->Option<Vec<String>>{
let items=match d.get("risk_items"){
Some(J::Arr(a))if!a.is_empty()=>a,
_=>return None,
};
let re=rx(r"R-\d+");
let mut ids=Vec::new();
for item in items{
if!matches!(item,J::Obj(_)){
return None;
}
let rid=match item.get("id"){
Some(J::Str(s))=>s,
_=>return None,
};
let cs=cs_of(rid);
match find_at(&re,&cs,Fl::default(),0){
Some(m)if m.e==cs.len()=>ids.push(rid.clone()),
_=>return None,
}
}
Some(ids)
}
fn defined_reqs(text:&str)->BTreeSet<String>{
let re=rx(r"^\|[ \t]*(REQ-\d+)[ \t]*\|");
let cs=cs_of(text);
let mut s=BTreeSet::new();
for m in find_all(&re,&cs,Fl{m:true,i:false}){
if let Some(g)=grp(&cs,&m,1){
s.insert(g);
}
}
s
}
fn traceability_reqs(text:&str)->BTreeSet<String>{
let lines=py_lines(text);
let hre=rx(
r"^\|\s*Scenario\s*\|\s*Req\s*\|\s*ASVS\s*\|\s*800-53\s*\|\s*CC\s*\|\s*Technique\s*\|\s*Tier\s*\|",
);
let rre=rx(r"REQ-\d+");
for(i,line)in lines.iter().enumerate(){
let cs=cs_of(line);
if find_at(&hre,&cs,Fl{m:true,i:false},0).is_none(){
continue;
}
let mut reqs=BTreeSet::new();
for row in&lines[i+1..]{
if!row.trim_start().starts_with('|'){
break;
}
let t1=row.trim();
let t2=t1.trim_matches('|');
let cells:Vec<&str> =t2.split('|').map(|c|c.trim()).collect();
if cells.len()!=7{
continue;
}
let cc=cs_of(cells[1]);
if let Some(m)=find_at(&rre,&cc,Fl::default(),0){
if m.e==cc.len(){
reqs.insert(cells[1].to_string());
}
}
}
return reqs;
}
BTreeSet::new()
}
const INFO_ITEMS:[&str;6]=[
"test design specification",
"test case specification",
"test procedure specification",
"test environment requirements",
"test result / execution log",
"test completion report",
];
fn section_body(text:&str,name:&str)->String{
let hre=rx(&format!(r"^#{{1,6}}\s+{}\s*$",name));
let cs=cs_of(text);
let m=match search_re(&hre,&cs,Fl{m:true,i:false},0){
Some(m)=>m,
None=>return String::new(),
};
let rest:Vec<char> =cs[m.e..].to_vec();
let nre=rx(r"^#{1,6}\s+");
if let Some(n)=search_re(&nre,&rest,Fl{m:true,i:false},0){
rest[..n.s].iter().collect()
}else{
rest.iter().collect()
}
}
fn defined_risks(text:&str)->BTreeSet<String>{
let body=section_body(text,"Risk & tier");
let re=rx(r"^\|[ \t]*`?(R-\d+)`?[ \t]*\|");
let cs=cs_of(&body);
let mut s=BTreeSet::new();
for m in find_all(&re,&cs,Fl{m:true,i:false}){
if let Some(g)=grp(&cs,&m,1){
s.insert(g);
}
}
s
}
const NON_LOCAL:[&str;7]=[
"http://","https://","ftp://","mailto:","data:","//","#",
];
fn starts_nonlocal(s:&str)->bool{
NON_LOCAL.iter().any(|p|s.starts_with(p))
}
fn index_targets(index_path:&str)->Vec<String>{
let text=fs::read_to_string(index_path).unwrap_or_default();
let cs=cs_of(&text);
let mut raw:Vec<String> =Vec::new();
let inl=rx(r#"\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)"#);
for m in find_all(&inl,&cs,Fl::default()){
if let Some(g)=grp(&cs,&m,1){
raw.push(g);
}
}
let rdf=rx(r"^\s*\[([^\]]+)\]:\s*<?([^\s>]+)>?");
for m in find_all(&rdf,&cs,Fl{m:true,i:false}){
if let Some(g)=grp(&cs,&m,2){
raw.push(g);
}
}
let base=dirname(index_path);
let mut out=Vec::new();
for item in raw{
let t=unquote(item.trim());
let target=t.split('#').next().unwrap_or("").to_string();
if target.is_empty()||starts_nonlocal(&target){
continue;
}
out.push(norm(&join_path(&base,&target)));
}
out
}
struct ResEnt{
json:Option<String>,
found:Vec<(&'static str,Vec<i128>)>,
md:Vec<String>,
}
fn index_result_entries(index_path:&str)->Vec<ResEnt>{
let text=fs::read_to_string(index_path).unwrap_or_default();
let cs=cs_of(&text);
let rdf_re=rx(r"^\s*\[([^\]]+)\]:\s*<?([^\s>]+)>?");
let mut ref_defs:HashMap<String,String> =HashMap::new();
for m in find_all(&rdf_re,&cs,Fl{m:true,i:false}){
if let(Some(k),Some(v))=(grp(&cs,&m,1),grp(&cs,&m,2)){
ref_defs.insert(k,v);
}
}
let ent_re=rx(r"^[ \t]*-[ \t]+\[");
let starts:Vec<usize> =find_all(&ent_re,&cs,Fl{m:true,i:false})
.iter()
.map(|m|m.s)
.collect();
let base=dirname(index_path);
let rel_re=rx(r"^#{1,6}[ \t]+[^\n]*(?:関連|related|参照|notes)[^\n]*$");
let related=search_re(&rel_re,&cs,Fl{m:true,i:true},0);
let main_end=related.map(|m|m.s).unwrap_or(cs.len());
let usage_re=rx(r"\]\[([^\]]+)\]");
let inline_re=rx(r#"\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)"#);
let count_claim=rx(r"\d+[ \t]+(?:passed|failed|skipped)\b");
let mut out=Vec::new();
for(i,start)in starts.iter().enumerate(){
let end=if i+1<starts.len(){
starts[i+1]
}else{
cs.len()
};
let block:Vec<char> =cs[*start..end].to_vec();
let mut candidates:Vec<String> =Vec::new();
for m in find_all(&usage_re,&block,Fl::default()){
if let Some(label)=grp(&block,&m,1){
candidates.push(ref_defs.get(&label).cloned().unwrap_or_default());
}
}
for m in find_all(&inline_re,&block,Fl::default()){
if let Some(g)=grp(&block,&m,1){
candidates.push(g);
}
}
let mut json_paths:Vec<String> =Vec::new();
let mut md_names:Vec<String> =Vec::new();
for item in candidates{
let u=unquote(item.trim());
let raw=u.split('#').next().unwrap_or("").to_string();
if raw.is_empty()||starts_nonlocal(&raw){
continue;
}
if raw.ends_with(".md"){
md_names.push(basename(&raw));
}
if!(raw.ends_with(".json")||raw.contains("test-run-")){
continue;
}
let resolved=norm(&join_path(&base,&raw));
if resolved.ends_with(".json")&&!json_paths.contains(&resolved){
json_paths.push(resolved);
}
}
let is_evidence=*start<main_end
||!json_paths.is_empty()
||search_re(&count_claim,&block,Fl{m:false,i:true},0).is_some()
||md_names
.iter()
.any(|n|n.starts_with("test-")&&n.ends_with(".md"));
if!is_evidence{
continue;
}
let mut found:Vec<(&'static str,Vec<i128>)> =Vec::new();
for key in["passed","failed","skipped"]{
let re=rx(&format!(r"(\d+)[ \t]+{}\b",key));
let mut claims=Vec::new();
for m in find_all(&re,&block,Fl{m:false,i:true}){
if let Some(g)=grp(&block,&m,1){
match g.parse::<i128>(){
Ok(v)=>claims.push(v),
Err(_)=>claims.push(i128::MAX),
}
}
}
if!claims.is_empty(){
found.push((key,claims));
}
}
if json_paths.is_empty(){
out.push(ResEnt{
json:None,
found,
md:md_names,
});
}else{
for jp in json_paths{
out.push(ResEnt{
json:Some(jp),
found:found.clone(),
md:md_names.clone(),
});
}
}
}
out
}
fn check(evidence_files:&[String],spec_files:&[String])->(usize,Vec<String>){
let mut errors:Vec<String> =Vec::new();
let mut covered:BTreeSet<String> =BTreeSet::new();
let mut req_entries:Vec<(String,String,Option<J>)> =Vec::new();
let mut risk_entries:Vec<(String,String,Option<Vec<String>>)> =Vec::new();
let mut ok=0usize;
let required=["spec_hash","timestamp","environment","results","signature"];
for f in evidence_files{
let text=match fs::read_to_string(f){
Ok(s)=>s,
Err(_)=>{
errors.push(format!("{}: INVALID_JSON",f));
continue;
}
};
let d=match parse_json(&text){
Some(x@J::Obj(_))=>x,
_=>{
errors.push(format!("{}: INVALID_JSON",f));
continue;
}
};
let missing:Vec<&str> =required
.iter()
.copied()
.filter(|k|d.get(k).is_none())
.collect();
if!missing.is_empty(){
errors.push(format!("{}: MISSING:{}",f,missing.join(",")));
continue;
}
let ts=match d.get("timestamp"){
Some(J::Str(s))=>s,
_=>{
errors.push(format!("{}: BAD_TIMESTAMP",f));
continue;
}
};
if!rfc_ok(ts){
errors.push(format!("{}: BAD_TIMESTAMP",f));
continue;
}
if!matches!(d.get("signature"),Some(J::Str(s))if s=="self-attested"){
errors.push(format!("{}: BAD_SIGNATURE",f));
continue;
}
if let Some(v)=d.get("document_type"){
if!matches!(v,J::Null){
let okdt=match v{
J::Str(s)=>DOCUMENT_TYPES.contains(&s.as_str()),
_=>false,
};
if!okdt{
errors.push(format!("{}: BAD_DOCUMENT_TYPE",f));
continue;
}
}
}
let top=match d.get("spec_hash"){
Some(J::Str(s))if s.starts_with("sha256:")=>s,
_=>{
errors.push(format!("{}: BAD_HASH_FORMAT",f));
continue;
}
};
let base=basename(f);
let after=match base.rsplit_once('-'){
Some((_,x))=>x,
None=>base.as_str(),
};
let prefix=after.strip_suffix(".json").unwrap_or(after);
if prefix.is_empty(){
errors.push(format!("{}: HASH_FILENAME_MISSING",f));
continue;
}
let tail:String=top
.chars()
.skip("sha256:".len())
.take(12)
.collect();
if prefix!=tail{
errors.push(format!("{}: HASH_FILENAME_MISMATCH",f));
continue;
}
let r=match d.get("results"){
Some(v@J::Obj(_))=>v,
_=>{
errors.push(format!("{}: FAILED_TESTS",f));
continue;
}
};
match r.get("failed"){
Some(J::Int(v))if*v==0=>{}
_=>{
errors.push(format!("{}: FAILED_TESTS",f));
continue;
}
}
match r.get("passed"){
Some(J::Int(v))if*v>0=>{}
_=>{
errors.push(format!("{}: NO_PASSING_TESTS",f));
continue;
}
}
let ri=|k:&str|match r.get(k){
Some(J::Int(v))if*v>=0=>Some(*v),
_=>None,
};
let(passed,failed,skipped)=match(ri("passed"),ri("failed"),ri("skipped")){
(Some(p),Some(fa),Some(sk))=>(p,fa,sk),
_=>{
errors.push(format!("{}: BAD_RESULTS_TYPE",f));
continue;
}
};
let notes=match d.get("notes"){
None=>String::new(),
Some(J::Str(s))=>s.clone(),
Some(_)=>{
errors.push(format!("{}: BAD_NOTES_TYPE",f));
continue;
}
};
if skipped>0{
let re=rx(r"(\d+)\s*ignored\b");
let cs=cs_of(&notes);
let justified=find_all(&re,&cs,Fl{m:false,i:true}).iter().any(|m|{
grp(&cs,m,1)
.and_then(|x|x.parse::<i128>().ok())
==Some(skipped)
});
if!justified{
errors.push(format!("{}: SKIPPED_TESTS",f));
continue;
}
}
let mut broke=false;
for(label,key,fallback)in[
("passed","passed",None),
("failed","failed",None),
("ignored","skipped",Some(0i128)),
("skipped","skipped",Some(0i128)),
]{
let expected:Option<i128> =match r.get(key){
Some(J::Int(v))=>Some(*v),
_=>fallback,
};
let re=rx(&format!(r"(\d+)\s*{}",label));
let cs=cs_of(&notes);
let mut mismatch=false;
for m in find_all(&re,&cs,Fl{m:false,i:true}){
let n=grp(&cs,&m,1).and_then(|x|x.parse::<i128>().ok());
if expected.is_none()||n.is_none()||n!=expected{
mismatch=true;
break;
}
}
if mismatch{
errors.push(format!("{}: NOTES_{}_MISMATCH",f,label.to_uppercase()));
broke=true;
break;
}
}
if!broke{
let re=rx(r"(\d+)\s*(?:件|checks?|テスト)");
let cs=cs_of(&notes);
let expected=match r.get("passed"){
Some(J::Int(v))=>Some(*v),
_=>None,
};
let mut mismatch=false;
for m in find_all(&re,&cs,Fl::default()){
let n=grp(&cs,&m,1).and_then(|x|x.parse::<i128>().ok());
if expected.is_none()||n.is_none()||n!=expected{
mismatch=true;
break;
}
}
if mismatch{
errors.push(format!("{}: NOTES_COUNT_MISMATCH",f));
}
}
let refj=match d.get("test_basis_ref"){
Some(v@J::Obj(_))=>v,
_=>{
errors.push(format!("{}: NO_SPEC_PATH",f));
continue;
}
};
let spec_path=match refj.get("spec_path"){
Some(J::Str(s))if!s.is_empty()=>s.clone(),
_=>{
errors.push(format!("{}: NO_SPEC_PATH",f));
continue;
}
};
let sp_norm=norm(&spec_path);
req_entries.push((f.clone(),sp_norm.clone(),refj.get("requirements").cloned()));
risk_entries.push((f.clone(),sp_norm.clone(),evidence_risk_ids(&d)));
if!Path::new(&spec_path).is_file(){
errors.push(format!("{}: SPEC_PATH_NOT_FOUND:{}",f,spec_path));
continue;
}
let spec_text=match fs::read_to_string(&spec_path){
Ok(s)=>s,
Err(_)=>{
errors.push(format!("{}: SPEC_UNREADABLE",f));
continue;
}
};
let det=contract_keywords(&spec_text);
let noted=note_counts(&notes);
let mut unc=false;
for i in 0..16{
if noted[i]<det[i]{
unc=true;
break;
}
}
if unc{
errors.push(format!("{}: SCENARIO_STEP_UNCOVERED",f));
continue;
}
let actual=format!(
"sha256:{}",
sha256(&fs::read(&spec_path).unwrap_or_default())
);
if actual!=*top{
errors.push(format!("{}: SPEC_HASH_MISMATCH:{}",f,spec_path));
continue;
}
if let Some(nested)=refj.get("spec_hash"){
let bad=match nested{
J::Null=>false,
J::Str(s)=>s!=top,
_=>true,
};
if bad{
errors.push(format!("{}: NESTED_HASH_MISMATCH",f));
continue;
}
}
let scen=rx(r"^[ \t]*Scenario[ \t]*:");
let scs=cs_of(&spec_text);
let scenario_count=find_all(&scen,&scs,Fl{m:true,i:false}).len();
let executed=passed+failed;
if scenario_count==0||executed<scenario_count as i128{
errors.push(format!("{}: SCENARIO_COUNT_MISMATCH",f));
continue;
}
covered.insert(sp_norm);
ok+=1;
}
let spec_set:BTreeSet<String> =spec_files.iter().map(|s|norm(s)).collect();
for spec in spec_files{
if!covered.contains(&norm(spec)){
errors.push(format!("MISSING_EVIDENCE:{}",spec));
}
}
for spec in spec_files{
let spec_text=match fs::read_to_string(spec){
Ok(s)=>s,
Err(_)=>{
errors.push(format!("SPEC_UNREADABLE:{}",spec));
continue;
}
};
for sec in["Test basis","Risk & tier","Design technique","Document map"]{
let pat=format!(r"^#{{1,6}}\s+{}\s*$",sec);
if!has(&pat,&spec_text,Fl{m:true,i:false}){
errors.push(format!("MISSING_SECTION:{}:{}",spec,sec));
}
}
if!has(
r"^\|\s*Scenario\s*\|\s*Req\s*\|\s*ASVS\s*\|\s*800-53\s*\|\s*CC\s*\|\s*Technique\s*\|\s*Tier\s*\|",
&spec_text,
Fl{m:true,i:false},
){
errors.push(format!("MISSING_TRACEABILITY:{}",spec));
}
let sp_norm=norm(spec);
let entries:Vec<&(String,String,Option<J>)> =
req_entries.iter().filter(|e|e.1==sp_norm).collect();
let def_reqs=defined_reqs(&spec_text);
let trc_reqs=traceability_reqs(&spec_text);
if entries.is_empty(){
errors.push(format!("REQ_SET_MISMATCH:{}",spec));
}
for(evi_file,_,evi_reqs)in entries{
let ok_req=match evi_reqs{
Some(J::Arr(a))=>{
let mut all_str=true;
let mut set=BTreeSet::new();
for x in a{
if let J::Str(s)=x{
set.insert(s.clone());
}else{
all_str=false;
break;
}
}
all_str
&&!def_reqs.is_empty()
&&!trc_reqs.is_empty()
&&set==def_reqs
&&def_reqs==trc_reqs
}
_=>false,
};
if!ok_req{
errors.push(format!("REQ_SET_MISMATCH:{}:{}",spec,evi_file));
}
}
let risk_entries_s:Vec<&(String,String,Option<Vec<String>>)> =
risk_entries.iter().filter(|e|e.1==sp_norm).collect();
let def_risks=defined_risks(&spec_text);
if def_risks.is_empty(){
errors.push(format!("RISK_SET_MISMATCH:{}:NO_RISK_IDS",spec));
}
for(evi_file,_,evi_risks)in risk_entries_s{
let okr=match evi_risks{
Some(v)=>{
let s:BTreeSet<String> =v.iter().cloned().collect();
s==def_risks
}
None=>false,
};
if!okr{
errors.push(format!("RISK_SET_MISMATCH:{}:{}",spec,evi_file));
}
}
let doc_map=section_body(&spec_text,"Document map");
for item in INFO_ITEMS{
if!doc_map.contains(item){
errors.push(format!("MISSING_INFO_ITEM:{}:{}",spec,item));
}
}
if!has(r"\btailored\b",&doc_map,Fl{m:false,i:true}){
errors.push(format!("MISSING_CONFORMANCE:{}:tailored",spec));
}
if!has(r"full conformance\s+は主張しない",&doc_map,Fl::default()){
errors.push(format!("MISSING_CONFORMANCE:{}:no-full-claim",spec));
}
}
for(evi_file,spec_norm,_)in&req_entries{
let first=spec_norm.split('/').next().unwrap_or("");
if spec_norm.starts_with('/')
||spec_norm==".."
||spec_norm.starts_with("../")
||first!="specs"
||!spec_set.contains(spec_norm)
{
errors.push(format!("REQ_SPEC_UNRESOLVED:{}:{}",evi_file,spec_norm));
}
}
for(index_path,artifacts,kind)in[
("specs/index.md",spec_files,"SPEC"),
("evidence/index.md",evidence_files,"EVIDENCE"),
]{
if!Path::new(index_path).is_file(){
errors.push(format!("INDEX_NOT_FOUND:{}",index_path));
continue;
}
let linked:BTreeSet<String> =index_targets(index_path).into_iter().collect();
let mut arts=artifacts.to_vec();
arts.sort();
for artifact in arts{
if!linked.contains(&norm(&artifact)){
errors.push(format!("{}_NOT_IN_INDEX:{}",kind,artifact));
}
}
for target in&linked{
if!Path::new(target).exists(){
errors.push(format!("INDEX_BROKEN_LINK:{}:{}",index_path,target));
}
}
let mut consumed:BTreeSet<String> =BTreeSet::new();
if kind=="EVIDENCE"{
for ent in index_result_entries(index_path){
let jp=match ent.json{
Some(j)=>j,
None=>{
errors.push(format!("INDEX_UNRESOLVED_ENTRY:{}",index_path));
continue;
}
};
let has_pf=ent.found.iter().any(|(k,_)|*k=="passed")
&&ent.found.iter().any(|(k,_)|*k=="failed");
if!has_pf{
errors.push(format!("INDEX_RESULT_MISSING:{}",index_path));
continue;
}
if!Path::new(&jp).is_file(){
continue;
}
consumed.insert(jp.clone());
let txt=match fs::read_to_string(&jp){
Ok(s)=>s,
Err(_)=>continue,
};
let doc=match parse_json(&txt){
Some(x)=>x,
None=>continue,
};
match doc.get("results"){
None=>{
if!ent.found.is_empty(){
errors.push(format!("INDEX_RESULT_MISMATCH:{}",index_path));
}
}
Some(res@J::Obj(_))=>{
for(key,claims)in&ent.found{
let actual=match res.get(key){
Some(J::Int(v))=>Some(*v),
_=>None,
};
let okc=match actual{
Some(v)=>claims.iter().all(|c|*c==v),
None=>false,
};
if!okc{
errors.push(format!("INDEX_RESULT_MISMATCH:{}",index_path));
break;
}
}
}
Some(_)=>continue,
}
let mut spec_ref_name=String::new();
if let Some(rj)=doc.get("test_basis_ref"){
if matches!(rj,J::Obj(_)){
if let Some(J::Str(sp))=rj.get("spec_path"){
spec_ref_name=basename(sp);
}
}
}
if!spec_ref_name.is_empty()
&&(ent.md.is_empty()||ent.md.iter().any(|n|n!=&spec_ref_name))
{
errors.push(format!("INDEX_SPEC_MISMATCH:{}",index_path));
}
}
}
if kind=="EVIDENCE"{
let idx_text=fs::read_to_string(index_path).unwrap_or_default();
let ics=cs_of(&idx_text);
let base=dirname(index_path);
let rdf_re=rx(r"^\s*\[([^\]]+)\]:\s*<?([^\s>]+)>?");
for m in find_all(&rdf_re,&ics,Fl{m:true,i:false}){
let g=match grp(&ics,&m,2){
Some(x)=>x,
None=>continue,
};
let u=unquote(g.trim());
let raw=u.split('#').next().unwrap_or("").to_string();
if raw.is_empty()||starts_nonlocal(&raw){
continue;
}
if!(raw.ends_with(".json")||raw.contains("test-run-")){
continue;
}
let resolved=norm(&join_path(&base,&raw));
if resolved.ends_with(".json")&&!consumed.contains(&resolved){
errors.push(format!("INDEX_UNRESOLVED_ENTRY:{}",index_path));
break;
}
}
}
}
(ok,errors)
}
