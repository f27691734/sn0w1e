<script setup lang="ts">
import {computed,ref} from 'vue'
import {errorMessage,get} from '../api'
const props=defineProps<{id:string;files:{id:string;path:string;status:string}[]}>()
const doc=ref('')
const name=ref('')
const error=ref('')
const index=ref(0)
let request=0
async function open(path:string,title:string){
  const ticket=++request
  try {
    const data=await get<{markdown?:string}>('/security-agent/operations/'+props.id+'/'+path)
    if(ticket!==request)return
    name.value=title
    doc.value=data.markdown??Object.entries(data).map(([key,value])=>'## '+key+'\n'+JSON.stringify(value,null,2)).join('\n')
    index.value=0
    error.value=''
  } catch(e){if(ticket===request)error.value=errorMessage(e)}
}
const pages=computed(()=>{
  const values:{title:string;lines:string[]}[]=[]
  let fence=false
  for(const line of doc.value.split('\n')){
    if(/^(```|~~~)/.test(line))fence=!fence
    const heading=!fence && line.match(/^#{1,6}\s+(.+)$/)
    if(heading||!values.length||values[values.length-1].lines.length>=150)
      values.push({title:heading?heading[1]:values.length?'续页 '+(values.length+1):'文档开头',lines:[]})
    values[values.length-1].lines.push(line)
  }
  return values
})
</script>
<template>
  <section class="panel" id="artifacts">
    <h2>阶段产物与项目资料</h2>
    <div class="actions"><el-button @click="open('phase-1','项目画像与历史概况')">项目画像与历史概况</el-button><el-button @click="open('phase-2','威胁模型与版本')">威胁模型与版本</el-button></div>
    <el-alert v-if="error" type="warning" :title="error"/>
    <p v-if="!files.length">等待模型生成产物。</p>
    <div v-for="file in files" :key="file.id" class="location"><el-button link type="primary" @click="open('artifacts/'+file.id,file.path)">{{ file.path }}</el-button> {{ file.status }}</div>
    <template v-if="name">
      <h3 class="location">{{ name }}</h3>
      <div class="actions">
        <el-select v-model="index" filterable style="max-width:420px" aria-label="文档章节">
          <el-option v-for="(part,i) in pages" :key="i" :value="i" :label="(i+1)+' · '+part.title.slice(0,110)"/>
        </el-select>
        <el-button :disabled="index===0" @click="index--">上一节</el-button><el-button :disabled="index+1>=pages.length" @click="index++">下一节</el-button>
        <el-button @click="name='';doc=''">收起</el-button>
      </div>
      <pre class="source-code">{{ pages[index]?.lines.join('\n') }}</pre>
    </template>
  </section>
</template>
