const source=document.querySelector('#source');
const output=document.querySelector('#output');
const status=document.querySelector('#status');
const formatSelect=document.querySelector('#format');
const urlSafeWrap=document.querySelector('#urlsafe-wrap');

function encode(format,value,urlSafe){
  switch(format){
    case 'hex': return Array.from(new TextEncoder().encode(value),b=>b.toString(16).padStart(2,'0')).join('');
    case 'base64': {
      let raw=''; for(const b of new TextEncoder().encode(value)) raw+=String.fromCharCode(b);
      let result=btoa(raw); return urlSafe?result.replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''):result;
    }
    case 'unicode': return Array.from(value).map(ch=>Array.from({length:ch.length},(_,i)=>'\\u'+ch.charCodeAt(i).toString(16).padStart(4,'0')).join('')).join('');
    case 'urlcomponent': return encodeURIComponent(value);
    case 'url': return encodeURI(value);
    case 'html': return value.replace(/[&<>"']/g,ch=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  }
}
function decode(format,value,urlSafe){
  switch(format){
    case 'hex': {
      const hex=value.replace(/\s+/g,'').replace(/^(?:0x)/i,'');
      if(hex.length%2) throw Error('十六进制字符数必须为偶数');
      if(!/^[\da-f]*$/i.test(hex)) throw Error('包含非十六进制字符');
      const bytes=Uint8Array.from(hex.match(/.{2}/g)||[],b=>parseInt(b,16));
      return new TextDecoder('utf-8',{fatal:true}).decode(bytes);
    }
    case 'base64': {
      let v=value.trim(); if(urlSafe)v=v.replace(/-/g,'+').replace(/_/g,'/');
      if(!/^[A-Za-z\d+/]*={0,2}$/.test(v)||v.length%4===1) throw Error('Base64 格式无效');
      v=v.replace(/=+$/,'').padEnd(Math.ceil(v.replace(/=+$/,'').length/4)*4,'=');
      const bytes=Uint8Array.from(atob(v),c=>c.charCodeAt(0)); return new TextDecoder('utf-8',{fatal:true}).decode(bytes);
    }
    case 'unicode': return value.replace(/\\u(?:\{([\da-fA-F]{1,6})\}|([\da-fA-F]{4}))/g,(_,point,unit)=>{const n=parseInt(point||unit,16);if(n>0x10ffff)throw Error('Unicode 码点超出范围');return String.fromCodePoint(n);});
    case 'urlcomponent': return decodeURIComponent(value);
    case 'url': return decodeURI(value);
    case 'html': return value.replace(/&(?:amp|lt|gt|quot|apos|#39|#\d+|#x[\da-f]+);/gi,entity=>{const named={'&amp;':'&','&lt;':'<','&gt;':'>','&quot;':'"','&apos;':"'",'&#39;':"'"};if(named[entity.toLowerCase()]!==undefined)return named[entity.toLowerCase()];const hex=/^&#x([\da-f]+);$/i.exec(entity);const dec=/^&#(\d+);$/.exec(entity);const n=parseInt((hex||dec)[1],hex?16:10);if(n>0x10ffff)throw Error('HTML 实体码点超出范围');return String.fromCodePoint(n);});
  }
}
function updateFormat(){urlSafeWrap.hidden=formatSelect.value!=='base64';}
formatSelect.addEventListener('change',updateFormat);updateFormat();
document.querySelector('#convert').addEventListener('click',()=>{const mode=document.querySelector('[name=mode]:checked').value;const format=formatSelect.value;const urlSafe=document.querySelector('#urlsafe').checked;const lines=source.value.split(/\r?\n/),errors=[];const result=lines.map((line,i)=>{if(!line)return '';try{return mode==='encode'?encode(format,line,urlSafe):decode(format,line,urlSafe);}catch(e){const message=e.message||'内容无效';errors.push(`第 ${i+1} 行：${message}`);return `⟦错误：${message}⟧`;}});output.value=result.join('\n');status.hidden=false;status.className='status '+(errors.length?'warning':'success');status.textContent=errors.length?`完成，${errors.length} 行未能转换。\n${errors.join('\n')}`:`完成：${lines.length} 行已处理。`;});
document.querySelector('#clear').addEventListener('click',()=>{source.value='';output.value='';status.hidden=true;});
document.querySelector('#copy').addEventListener('click',async()=>{try{await navigator.clipboard.writeText(output.value);}catch{output.select();document.execCommand('copy');}status.hidden=false;status.className='status success';status.textContent='结果已复制。';});
