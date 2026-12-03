from __future__ import annotations
import queue, threading, time, hashlib, json, os
from collections import deque
from datetime import datetime
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from ai_detector import RansomwareAIDetector
from enhancement_3_honeypot.honeypot_manager import HoneypotManager
from enhancement_4_threat_feed.threat_feed_db import ThreatDatabase
from enhancement_4_threat_feed.threat_feed_collector import ThreatFeedCollector
from enhancement_4_threat_feed.threat_matcher import ThreatMatcher, DEFAULT_THREAT_RISK
from enhancement_5_blockchain_awareness.blockchain_ledger import BlockchainLedger
from enhancement_5_blockchain_awareness.awareness_engine import AwarenessEngine
from enhancement_5_blockchain_awareness.security_event import SecurityEvent, EventType, Severity

ROOT = Path(__file__).resolve().parent
WEIGHTS = {'CREATED':2, 'MODIFIED':3, 'DELETED':15, 'RENAMED':25}
SUSPICIOUS_EXTENSIONS = {'.locked','.encrypted','.enc','.wncry','.wcry','.crypt','.locky','.ryk','.zepto','.cerber','.crypted','.crypto','.ransom'}

class WatchHandler(FileSystemEventHandler):
    def __init__(self, app): self.app=app
    def on_created(self,e):
        if not e.is_directory: self.app.event_queue.put(('CREATED',e.src_path,None,time.time()))
    def on_modified(self,e):
        if not e.is_directory: self.app.event_queue.put(('MODIFIED',e.src_path,None,time.time()))
    def on_deleted(self,e):
        if not e.is_directory: self.app.event_queue.put(('DELETED',e.src_path,None,time.time()))
    def on_moved(self,e):
        if not e.is_directory: self.app.event_queue.put(('RENAMED',e.dest_path,e.src_path,time.time()))

class NEONApp:
    BG='#080A12'; PANEL='#101321'; PANEL2='#15192A'; CYAN='#00F0FF'; PURPLE='#A855F7'; PINK='#FF3CAC'; TEXT='#F4F7FF'; MUTED='#8992A8'; GREEN='#35F0B0'; YELLOW='#FFD166'; RED='#FF3864'
    def __init__(self, root):
        self.root=root; root.title('NEON//Ransomware Early Warning System'); root.geometry('1300x850'); root.minsize(1050,700); root.configure(bg=self.BG)
        self.folder=None; self.observer=None; self.monitoring=False; self.event_queue=queue.Queue(); self.events=deque(maxlen=3000); self.history=deque(maxlen=120)
        self.total=0; self.threat_matches=0; self.honeypot_triggers=0; self.ai_result={}; self.last_threat=None
        self.ai=RansomwareAIDetector()
        self.honeypots=HoneypotManager(); self.honeypots.add_listener(self._honeypot_callback)
        self.threat_db=ThreatDatabase(str(ROOT/'threat_intelligence.db')); self.collector=ThreatFeedCollector(db=self.threat_db); self.matcher=ThreatMatcher(db=self.threat_db,risk_per_match=DEFAULT_THREAT_RISK)
        self.ledger=BlockchainLedger(ROOT/'security_ledger.jsonl'); self.awareness=AwarenessEngine(ROOT/'awareness_state.json')
        self._style(); self._build_ui(); self._refresh(); self._process_queue(); self.root.protocol('WM_DELETE_WINDOW',self.close)
        self._ledger_event('SYSTEM','Application started', 'INFO', {'version':'integrated'})

    def _style(self):
        style=ttk.Style();
        try: style.theme_use('clam')
        except tk.TclError: pass
        style.configure('TNotebook',background=self.BG,borderwidth=0); style.configure('TNotebook.Tab',background=self.PANEL2,foreground=self.TEXT,padding=(15,8),font=('Consolas',10,'bold')); style.map('TNotebook.Tab',background=[('selected',self.PURPLE)],foreground=[('selected',self.TEXT)])
        style.configure('TFrame',background=self.BG); style.configure('TLabelframe',background=self.PANEL,foreground=self.CYAN); style.configure('TLabelframe.Label',background=self.PANEL,foreground=self.CYAN,font=('Consolas',10,'bold')); style.configure('TLabel',background=self.BG,foreground=self.TEXT); style.configure('TButton',padding=7)
        style.configure('Treeview',background=self.PANEL,fieldbackground=self.PANEL,foreground=self.TEXT,rowheight=25); style.configure('Treeview.Heading',background=self.PANEL2,foreground=self.CYAN)

    def _build_ui(self):
        header=tk.Frame(self.root,bg=self.BG); header.pack(fill='x',padx=18,pady=(14,8))
        tk.Label(header,text='NEON//RANSOMWARE EWS',bg=self.BG,fg=self.TEXT,font=('Segoe UI',23,'bold')).pack(side='left')
        tk.Label(header,text='  LIVE DETECTION • AI • HONEYPOTS • THREAT INTEL • AUDIT LEDGER',bg=self.BG,fg=self.CYAN,font=('Consolas',9,'bold')).pack(side='left',pady=(12,0))
        self.connection=tk.Label(header,text='● MONITOR OFFLINE',bg=self.BG,fg=self.RED,font=('Consolas',10,'bold')); self.connection.pack(side='right')
        self.folder_label=tk.Label(self.root,text='Monitored folder: none selected',bg=self.BG,fg=self.MUTED,font=('Consolas',9),anchor='w'); self.folder_label.pack(fill='x',padx=20)
        controls=tk.Frame(self.root,bg=self.BG); controls.pack(fill='x',padx=16,pady=8)
        self._btn(controls,'SELECT FOLDER',self.PURPLE,self.choose_folder).pack(side='left',padx=3)
        self._btn(controls,'START MONITOR',self.CYAN,self.start_monitor).pack(side='left',padx=3)
        self._btn(controls,'STOP MONITOR',self.RED,self.stop_monitor).pack(side='left',padx=3)
        self._btn(controls,'CREATE SAFE TEST DATA',self.GREEN,self.create_test_data).pack(side='left',padx=3)
        self.status=tk.Label(controls,text='● NO ACTIVE THREAT',bg=self.BG,fg=self.GREEN,font=('Consolas',11,'bold')); self.status.pack(side='right',padx=8)
        self.tabs=ttk.Notebook(self.root); self.tabs.pack(fill='both',expand=True,padx=16,pady=(0,12))
        self.overview=ttk.Frame(self.tabs); self.ai_tab=ttk.Frame(self.tabs); self.hp_tab=ttk.Frame(self.tabs); self.feed_tab=ttk.Frame(self.tabs); self.ledger_tab=ttk.Frame(self.tabs); self.awareness_tab=ttk.Frame(self.tabs)
        for f,n in [(self.overview,'Overview'),(self.ai_tab,'AI Detection'),(self.hp_tab,'Honeypots'),(self.feed_tab,'Threat Intelligence'),(self.ledger_tab,'Blockchain Log'),(self.awareness_tab,'User Awareness')]: self.tabs.add(f,text=n)
        self._build_overview(); self._build_ai(); self._build_honeypots(); self._build_feeds(); self._build_ledger(); self._build_awareness()

    def _btn(self,parent,text,color,command):
        return tk.Button(parent,text=text,command=command,bg=self.PANEL2,fg=color,activebackground=color,activeforeground=self.BG,relief='flat',font=('Consolas',9,'bold'),padx=10,pady=7,cursor='hand2')
    def _card(self,parent,title,value):
        box=tk.Frame(parent,bg=self.PANEL,highlightbackground=self.PURPLE,highlightthickness=1,padx=14,pady=10); tk.Label(box,text=title,bg=self.PANEL,fg=self.MUTED,font=('Consolas',9,'bold')).pack(anchor='w'); v=tk.Label(box,text=value,bg=self.PANEL,fg=self.CYAN,font=('Segoe UI',20,'bold')); v.pack(anchor='w'); return box,v
    def _build_overview(self):
        row=tk.Frame(self.overview,bg=self.BG); row.pack(fill='x',padx=12,pady=12)
        self.card_score=self._card(row,'LIVE RISK SCORE','0'); self.card_score[0].pack(side='left',fill='x',expand=True,padx=5)
        self.card_events=self._card(row,'FILESYSTEM EVENTS','0'); self.card_events[0].pack(side='left',fill='x',expand=True,padx=5)
        self.card_hp=self._card(row,'HONEYPOT TRIGGERS','0'); self.card_hp[0].pack(side='left',fill='x',expand=True,padx=5)
        self.card_ioc=self._card(row,'THREAT MATCHES','0'); self.card_ioc[0].pack(side='left',fill='x',expand=True,padx=5)
        chartbox=tk.LabelFrame(self.overview,text='RISK HISTORY',bg=self.PANEL,fg=self.CYAN); chartbox.pack(fill='x',padx=16,pady=5)
        self.chart=tk.Canvas(chartbox,height=160,bg='#060810',highlightthickness=0); self.chart.pack(fill='x',padx=8,pady=8)
        logbox=tk.LabelFrame(self.overview,text='LIVE FILESYSTEM EVENT STREAM',bg=self.PANEL,fg=self.CYAN); logbox.pack(fill='both',expand=True,padx=16,pady=8)
        self.log=tk.Text(logbox,bg='#070912',fg=self.TEXT,insertbackground=self.CYAN,font=('Consolas',9),state='disabled',wrap='none'); self.log.pack(fill='both',expand=True,padx=8,pady=8)
        self.log.tag_configure('critical',foreground=self.RED); self.log.tag_configure('warning',foreground=self.YELLOW); self.log.tag_configure('good',foreground=self.GREEN); self.log.tag_configure('system',foreground=self.CYAN)

    def _build_ai(self):
        tk.Label(self.ai_tab,text='AI-ASSISTED BEHAVIOR CLASSIFICATION',bg=self.BG,fg=self.CYAN,font=('Consolas',13,'bold')).pack(anchor='w',padx=16,pady=14)
        self.ai_summary=tk.Label(self.ai_tab,text='Waiting for filesystem activity.',bg=self.BG,fg=self.TEXT,font=('Consolas',11),justify='left'); self.ai_summary.pack(anchor='w',padx=18,pady=8)
        self.ai_features=tk.Text(self.ai_tab,height=9,bg=self.PANEL,fg=self.TEXT,font=('Consolas',10),state='disabled'); self.ai_features.pack(fill='x',padx=16,pady=8)
        tk.Label(self.ai_tab,text='Model note: Random Forest + Isolation Forest trained on synthetic starter data. Treat output as a demo signal, not a validated production detector.',bg=self.BG,fg=self.YELLOW,wraplength=1000,justify='left').pack(anchor='w',padx=18,pady=10)
        self._btn(self.ai_tab,'ANALYZE CURRENT WINDOW',self.PURPLE,self.run_ai).pack(anchor='w',padx=18,pady=5)

    def _build_honeypots(self):
        tk.Label(self.hp_tab,text='DECOY FILES / HONEYPOT MONITORING',bg=self.BG,fg=self.CYAN,font=('Consolas',13,'bold')).pack(anchor='w',padx=16,pady=14)
        self.hp_status=tk.Label(self.hp_tab,text='Status: INACTIVE',bg=self.BG,fg=self.MUTED,font=('Consolas',11)); self.hp_status.pack(anchor='w',padx=18,pady=5)
        self.hp_path=tk.Label(self.hp_tab,text='Decoy folder: none',bg=self.BG,fg=self.MUTED,wraplength=950); self.hp_path.pack(anchor='w',padx=18,pady=5)
        row=tk.Frame(self.hp_tab,bg=self.BG); row.pack(anchor='w',padx=14,pady=10)
        self._btn(row,'DEPLOY HONEYPOTS',self.PURPLE,self.deploy_honeypots).pack(side='left',padx=4)
        self._btn(row,'SIMULATE HONEYPOT TRIGGER',self.RED,self.demo_honeypot).pack(side='left',padx=4)
        self._btn(row,'REMOVE HONEYPOTS',self.YELLOW,self.remove_honeypots).pack(side='left',padx=4)
        tk.Label(self.hp_tab,text='Decoys are created in a uniquely named hidden subfolder. Cleanup removes only that subfolder. Deploy before starting monitoring to avoid logging initial file creation as a trigger.',bg=self.BG,fg=self.MUTED,wraplength=1000,justify='left').pack(anchor='w',padx=18,pady=10)

    def _build_feeds(self):
        tk.Label(self.feed_tab,text='THREAT INTELLIGENCE FEEDS',bg=self.BG,fg=self.CYAN,font=('Consolas',13,'bold')).pack(anchor='w',padx=16,pady=12)
        self.feed_stats=tk.Label(self.feed_tab,text='',bg=self.BG,fg=self.TEXT,font=('Consolas',10),justify='left'); self.feed_stats.pack(anchor='w',padx=18,pady=6)
        row=tk.Frame(self.feed_tab,bg=self.BG); row.pack(anchor='w',padx=14,pady=8)
        self._btn(row,'SYNC LIVE FEEDS',self.PURPLE,self.sync_feeds).pack(side='left',padx=4)
        self._btn(row,'DEMO KNOWN HASH MATCH',self.RED,self.demo_threat_match).pack(side='left',padx=4)
        self._btn(row,'REFRESH STATS',self.CYAN,self.refresh_feed_stats).pack(side='left',padx=4)
        tk.Label(self.feed_tab,text='Sources: ThreatFox, URLhaus, Feodo Tracker. The bundled seed indicators work offline; live feed sync requires internet access. Hash matching compares file hashes only and does not execute files.',bg=self.BG,fg=self.MUTED,wraplength=1000,justify='left').pack(anchor='w',padx=18,pady=10)
        self.feed_log=tk.Text(self.feed_tab,height=14,bg=self.PANEL,fg=self.TEXT,font=('Consolas',9),state='disabled'); self.feed_log.pack(fill='both',expand=True,padx=16,pady=10)

    def _build_ledger(self):
        tk.Label(self.ledger_tab,text='TAMPER-EVIDENT SECURITY EVENT LEDGER',bg=self.BG,fg=self.CYAN,font=('Consolas',13,'bold')).pack(anchor='w',padx=16,pady=12)
        self.ledger_status=tk.Label(self.ledger_tab,text='',bg=self.BG,fg=self.TEXT,font=('Consolas',10),justify='left'); self.ledger_status.pack(anchor='w',padx=18,pady=8)
        row=tk.Frame(self.ledger_tab,bg=self.BG); row.pack(anchor='w',padx=14,pady=8)
        self._btn(row,'VERIFY LEDGER INTEGRITY',self.GREEN,self.verify_ledger).pack(side='left',padx=4)
        self._btn(row,'REFRESH LEDGER',self.PURPLE,self.refresh_ledger).pack(side='left',padx=4)
        self.ledger_tree=ttk.Treeview(self.ledger_tab,columns=('idx','time','type','severity','hash'),show='headings',height=15)
        for col,w in [('idx',60),('time',180),('type',220),('severity',100),('hash',450)]: self.ledger_tree.heading(col,text=col.upper()); self.ledger_tree.column(col,width=w,anchor='w')
        self.ledger_tree.pack(fill='both',expand=True,padx=16,pady=10); self.refresh_ledger()

    def _build_awareness(self):
        tk.Label(self.awareness_tab,text='RANSOMWARE SAFETY & INCIDENT RESPONSE',bg=self.BG,fg=self.CYAN,font=('Consolas',13,'bold')).pack(anchor='w',padx=16,pady=12)
        tips='\n'.join('• '+x for x in ['Keep offline or immutable backups and test restoration.','Do not open unexpected attachments or enable macros from untrusted sources.','Use MFA and patch operating systems and applications.','If ransomware is suspected, isolate the device from networks; do not delete evidence.','Report the incident to your security/IT team and follow the response plan.'])
        tk.Label(self.awareness_tab,text=tips,bg=self.PANEL,fg=self.TEXT,font=('Segoe UI',11),justify='left',wraplength=1050,padx=18,pady=18).pack(fill='x',padx=16,pady=8)
        self.check_vars=[]; checklist=tk.LabelFrame(self.awareness_tab,text='SECURITY CHECKLIST',bg=self.PANEL,fg=self.CYAN); checklist.pack(fill='x',padx=16,pady=8)
        self.checklist_items=[('backup','Backups exist and restore was tested'),('mfa','MFA is enabled for important accounts'),('patch','Operating system and applications are patched'),('leastpriv','Daily account uses least privilege'),('irplan','Incident response contacts are known')]
        for key,label in self.checklist_items:
            var=tk.BooleanVar(value=key in self.awareness._checked_items); self.check_vars.append((key,var))
            tk.Checkbutton(checklist,text=label,variable=var,command=lambda k=key,v=var:self._toggle_check(k,v),bg=self.PANEL,fg=self.TEXT,selectcolor=self.PANEL2,activebackground=self.PANEL).pack(anchor='w',padx=10,pady=2)
        self.awareness_result=tk.Label(self.awareness_tab,text='Checklist progress: 0/5',bg=self.BG,fg=self.GREEN,font=('Consolas',10)); self.awareness_result.pack(anchor='w',padx=20,pady=5); self._btn(self.awareness_tab,'START 5-QUESTION SECURITY QUIZ',self.PURPLE,self.start_awareness_quiz).pack(anchor='w',padx=18,pady=10); self._update_check_progress()

    def choose_folder(self):
        p=filedialog.askdirectory(title='Choose a dedicated folder to monitor')
        if p:
            self.folder=Path(p).resolve(); self.folder_label.configure(text=f'Monitored folder: {self.folder}',fg=self.CYAN)

    def start_monitor(self):
        if not self.folder:
            messagebox.showwarning('Select folder','Choose a dedicated test folder first.'); return
        if self.monitoring:return
        try:
            self.observer=Observer(); self.observer.schedule(WatchHandler(self),str(self.folder),recursive=True); self.observer.start(); self.monitoring=True
            self.connection.configure(text='● MONITOR LIVE',fg=self.GREEN); self._log('[SYSTEM] Live filesystem monitor started.','system'); self._ledger_event('SYSTEM','Filesystem monitor started','INFO',{'folder':str(self.folder)})
        except Exception as e: messagebox.showerror('Monitor error',str(e))

    def stop_monitor(self):
        self.monitoring=False
        if self.observer:
            self.observer.stop(); self.observer.join(timeout=3); self.observer=None
        self.connection.configure(text='● MONITOR OFFLINE',fg=self.RED); self._log('[SYSTEM] Live filesystem monitor stopped.','system')

    def create_test_data(self):
        if not self.folder:
            p=filedialog.askdirectory(title='Choose a dedicated test folder');
            if not p:return
            self.folder=Path(p).resolve(); self.folder_label.configure(text=f'Monitored folder: {self.folder}',fg=self.CYAN)
        sample=self.folder/'EWS_SAMPLE_DATA'; sample.mkdir(parents=True,exist_ok=True)
        files={'normal_document.txt':'Harmless EWS test data.\n','project_report.txt':'Synthetic project report.\n','employee_records.csv':'employee_id,department\nTEST001,Demo\n','financial_report.txt':'Synthetic financial report; no real data.\n','backup_copy.txt':'Harmless backup placeholder.\n'}
        for name,content in files.items(): (sample/name).write_text(content,encoding='utf-8')
        self._log(f'[SYSTEM] Safe sample files created at {sample}.','system')

    def deploy_honeypots(self):
        if not self.folder:
            messagebox.showwarning('Select folder','Choose a dedicated test folder first.'); return
        if self.monitoring:
            messagebox.showwarning('Stop monitor first','Stop monitoring before deploying honeypots, then start it again.'); return
        try:
            stats=self.honeypots.deploy_honeypots(str(self.folder)); self.hp_status.configure(text=f"Status: ACTIVE | Decoys deployed: {stats['total_deployed']}",fg=self.GREEN); self.hp_path.configure(text=f'Decoy folder: {self.honeypots.decoy_root}',fg=self.CYAN)
            self._log(f'[HONEYPOT] Deployed {stats["total_deployed"]} decoy paths. Start monitoring, then edit a decoy file.','system'); self._ledger_event('SYSTEM','Honeypots deployed','INFO',{'count':stats['total_deployed']})
        except Exception as e: messagebox.showerror('Honeypot error',str(e))

    def remove_honeypots(self):
        self.honeypots.remove_honeypots(); self.hp_status.configure(text='Status: INACTIVE',fg=self.MUTED); self.hp_path.configure(text='Decoy folder: removed',fg=self.MUTED); self._log('[HONEYPOT] Removed only the generated decoy folder.','system')

    def _honeypot_callback(self,evt):
        # Filesystem events are processed on the Tk thread; callback is a fallback for direct calls.
        self.event_queue.put(('HONEYPOT_DIRECT',evt.file_path,evt.operation,evt.timestamp))

    def demo_honeypot(self):
        if not self.honeypots.active:
            messagebox.showinfo('Deploy first','Deploy honeypots first.'); return
        decoy=next((p for p in self.honeypots.honeypot_paths if Path(p).is_file()),None)
        if not decoy: return
        evt=self.honeypots.check_event(decoy,'SIMULATED_TRIGGER')
        if evt:
            # callback queues a direct event, handled by queue polling
            self._log(f'[HONEYPOT TEST] Trigger simulated for {Path(decoy).name}.','critical')

    def _process_queue(self):
        try:
            while True:
                kind,path,extra,ts=self.event_queue.get_nowait()
                if kind=='HONEYPOT_DIRECT':
                    # The normal file event handler already adds the trigger; this path is used only for manual demo.
                    if extra=='SIMULATED_TRIGGER': self._apply_honeypot_trigger(path,extra,ts)
                    continue
                self._handle_fs_event(kind,path,extra,ts)
        except queue.Empty: pass
        self.root.after(100,self._process_queue)

    def _handle_fs_event(self,kind,path,extra,ts):
        p=Path(path); score=WEIGHTS.get(kind,0); labels=[kind]
        if p.suffix.lower() in SUSPICIOUS_EXTENSIONS: score+=45; labels.append('SUSPICIOUS_EXTENSION')
        if kind=='MODIFIED' and sum(1 for e in self.events if ts-e['time']<=2 and e['kind']=='MODIFIED')>=8: score+=20; labels.append('RAPID_MODIFICATION')
        hp_evt=self.honeypots.check_event(path,kind)
        if hp_evt:
            # Callback is queued, but apply directly once to avoid double counting.
            score+=self.honeypots.risk_score_penalty; labels.append('HONEYPOT_TRIGGER'); self.honeypot_triggers+=1
            self._ledger_event(EventType.HONEYPOT_TRIGGER,'Honeypot triggered','CRITICAL',{'path':path,'operation':kind})
            self._log(f'[HONEYPOT] CRITICAL trigger: {kind} {p.name} (+100)','critical')
        threat=None
        if kind in ('CREATED','MODIFIED') and p.is_file():
            try: threat=self.matcher.match_file(str(p))
            except Exception as e: self._feed_log(f'[MATCH ERROR] {e}')
        if threat:
            score+=DEFAULT_THREAT_RISK; labels.append('THREAT_FEED_MATCH'); self.threat_matches+=1; self.last_threat=threat
            self._feed_log(threat.banner); self._ledger_event(EventType.THREAT_FEED_MATCH,'Threat intelligence match','CRITICAL',threat.to_dict())
        self.ai.record_event(kind,path)
        self.total+=1; self.events.append({'time':ts,'kind':kind,'path':path,'score':score,'labels':labels})
        sev='critical' if hp_evt or threat or score>=50 else 'warning' if score>=20 else 'good'
        self._log(f'[{datetime.now().strftime("%H:%M:%S")}] {" + ".join(labels):<44} {p.name} +{score}',sev)
        result=self.ai.analyze_activity(); self.ai_result=result; self._render_ai(result)
        if result['ai_prediction']!='NORMAL' and result['confidence']>=70:
            self._ledger_event(EventType.AI_DETECTION,'AI behavior classification', 'HIGH' if result['ai_prediction']=='RANSOMWARE' else 'MEDIUM',result)

    def _apply_honeypot_trigger(self,path,operation,ts):
        # Used by explicit demo button; add a single high-severity score event.
        self.honeypot_triggers+=1; self.events.append({'time':ts,'kind':'HONEYPOT_TRIGGER','path':path,'score':100,'labels':['HONEYPOT_TRIGGER']})
        self._ledger_event(EventType.HONEYPOT_TRIGGER,'Simulated honeypot trigger','CRITICAL',{'path':path,'operation':operation})
        self._log(f'[HONEYPOT] SIMULATED trigger: {Path(path).name} (+100)','critical')

    def _risk_score(self):
        now=time.time(); self.events=deque((e for e in self.events if now-e['time']<=10),maxlen=3000); return min(300,sum(e['score'] for e in self.events))

    def _refresh(self):
        score=self._risk_score(); self.card_score[1].configure(text=str(score),fg=self.RED if score>=150 else self.YELLOW if score>=80 else self.CYAN)
        self.card_events[1].configure(text=str(self.total)); self.card_hp[1].configure(text=str(self.honeypot_triggers)); self.card_ioc[1].configure(text=str(self.threat_matches))
        if any('HONEYPOT_TRIGGER' in e.get('labels',[]) for e in self.events): label='⚠ HONEYPOT TRIGGERED — CRITICAL'; color=self.RED
        elif score>=150: label='⚠ RANSOMWARE-LIKE ACTIVITY'; color=self.RED
        elif score>=80: label='⚠ HIGH RISK BEHAVIOR'; color=self.YELLOW
        elif score>=35: label='◈ ELEVATED ACTIVITY'; color=self.PURPLE
        else: label='● NO ACTIVE THREAT'; color=self.GREEN
        self.status.configure(text=label,fg=color); self.history.append(score); self._draw_chart(); self.root.after(350,self._refresh)

    def _draw_chart(self):
        c=self.chart; c.delete('all'); w=max(c.winfo_width(),500); h=150; c.create_line(30,10,30,h-20,fill='#29304A'); c.create_line(30,h-20,w-10,h-20,fill='#29304A')
        vals=list(self.history)
        if len(vals)<2:return
        peak=max(150,max(vals)); pts=[]
        for i,v in enumerate(vals): pts.extend([30+i*(w-45)/max(1,len(vals)-1), h-20-(v/peak)*(h-35)])
        c.create_line(*pts,fill=self.CYAN,width=2,smooth=True)
        y=h-20-(150/peak)*(h-35); c.create_line(30,y,w-10,y,fill=self.PINK,dash=(5,3)); c.create_text(w-50,y-8,text='150 threshold',fill=self.PINK,font=('Consolas',8))

    def run_ai(self):
        result=self.ai.analyze_activity(); self.ai_result=result; self._render_ai(result); self._ledger_event(EventType.AI_DETECTION,'Manual AI analysis','INFO',result)
    def _render_ai(self,result):
        self.ai_summary.configure(text=f"AI prediction: {result['ai_prediction']}\nConfidence: {result['confidence']}%\nAnomaly score: {result['anomaly_score']}\nHeuristic: {result['heuristic_prediction']}\nAI-adapted risk estimate: {result['adapted_risk_score']}/100",fg=self.RED if result['ai_prediction']=='RANSOMWARE' else self.YELLOW if result['ai_prediction']=='SUSPICIOUS' else self.GREEN)
        self.ai_features.configure(state='normal'); self.ai_features.delete('1.0','end'); self.ai_features.insert('end','Features (10-second window):\n'+'\n'.join(f'  {n}: {v}' for n,v in zip(['Modifications/sec','Renames/sec','Deletions/sec','Files observed','Suspicious extension count','Burst rate'],result['features']))); self.ai_features.configure(state='disabled')

    def sync_feeds(self):
        self._feed_log('[FEED] Starting live sync; this requires internet access...')
        def worker():
            summary=self.collector.update_all_feeds()
            self.root.after(0,lambda:self._finish_feed_sync(summary))
        threading.Thread(target=worker,daemon=True).start()
    def _finish_feed_sync(self,summary):
        self._feed_log(f"[FEED] Finished. fetched={summary['total_fetched']} added={summary['total_added']} success={summary['success']}")
        for err in summary.get('errors',[]): self._feed_log('[FEED WARNING] '+err)
        self.refresh_feed_stats()
    def refresh_feed_stats(self):
        try:
            s=self.threat_db.get_stats(); self.feed_stats.configure(text=f"Status: {s['feed_status']}\nLast update: {s['last_update']}\nTotal indicators: {s['total_indicators']}\nMalicious IPs: {s['malicious_ips']}\nDomains: {s['malicious_domains']}\nFile hashes: {s['file_hashes']}\nRansomware indicators: {s['ransomware_indicators']}\nRecorded matches: {s['total_matches']}")
        except Exception as e: self.feed_stats.configure(text=f'Could not read feed stats: {e}')
    def demo_threat_match(self):
        known='d9c0258dc7fe56f91665a3d75c04c59a35e76a086b6279f0fbdf5bc06df8b8d6'
        res=self.matcher.match_indicator(known,ioc_type='File Hash',context='Safe built-in demo')
        if res:
            self.threat_matches+=1; self.events.append({'time':time.time(),'kind':'THREAT_MATCH','path':'built-in known hash demo','score':80,'labels':['THREAT_FEED_MATCH']}); self.last_threat=res
            self._feed_log(res.banner); self._ledger_event(EventType.THREAT_FEED_MATCH,'Demo threat match','CRITICAL',res.to_dict()); self._log('[THREAT INTEL] Built-in indicator matched (+80).','critical'); self.refresh_feed_stats()
        else: self._feed_log('[DEMO] Seed indicator did not match; check database initialization.')

    def start_awareness_quiz(self):
        self.awareness.start_quiz(n=5)
        win=tk.Toplevel(self.root); win.title('NEON Security Awareness Quiz'); win.configure(bg=self.BG); win.geometry('680x420'); win.transient(self.root); win.grab_set()
        question_label=tk.Label(win,text='',bg=self.BG,fg=self.TEXT,font=('Segoe UI',12,'bold'),wraplength=620,justify='left'); question_label.pack(anchor='w',padx=20,pady=(20,12))
        selected=tk.IntVar(value=-1); options_frame=tk.Frame(win,bg=self.BG); options_frame.pack(fill='x',padx=20)
        feedback=tk.Label(win,text='',bg=self.BG,fg=self.CYAN,font=('Segoe UI',10),wraplength=620,justify='left'); feedback.pack(fill='x',padx=20,pady=12)
        button=self._btn(win,'SUBMIT ANSWER',self.CYAN,lambda: submit()); button.pack(anchor='e',padx=20,pady=12)
        def show_question():
            q=self.awareness.current_question()
            if not q:
                result=self.awareness.finish(); question_label.configure(text=f"Quiz complete: {result['score']}/{result['total']} ({result['percent']:.0f}%)\n{result['grade']}\nBest score: {result['best_score']:.0f}%")
                for child in options_frame.winfo_children(): child.destroy()
                feedback.configure(text=''); button.configure(text='CLOSE',command=win.destroy); return
            selected.set(-1); feedback.configure(text=''); question_label.configure(text=f"Question {q['number']} of {q['total']}\n\n{q['question']}")
            for child in options_frame.winfo_children(): child.destroy()
            for i,opt in enumerate(q['options']):
                tk.Radiobutton(options_frame,text=opt,variable=selected,value=i,bg=self.BG,fg=self.TEXT,selectcolor=self.PANEL2,activebackground=self.BG,wraplength=600,justify='left').pack(anchor='w',pady=4)
        def submit():
            if button.cget('text')=='NEXT QUESTION': show_question(); button.configure(text='SUBMIT ANSWER'); return
            if selected.get()<0: messagebox.showinfo('Choose an answer','Select an option first.',parent=win); return
            correct,explanation=self.awareness.answer(selected.get()); feedback.configure(text=('Correct. ' if correct else 'Not quite. ')+explanation,fg=self.GREEN if correct else self.YELLOW); button.configure(text='NEXT QUESTION')
        show_question()

    def _toggle_check(self,key,var):
        try:
            if var.get(): self.awareness._checked_items.add(key)
            else: self.awareness._checked_items.discard(key)
            self.awareness._save_state(); self._update_check_progress()
        except Exception: pass
    def _update_check_progress(self):
        count=sum(v.get() for _,v in self.check_vars); self.awareness_result.configure(text=f'Checklist progress: {count}/{len(self.check_vars)}')

    def _ledger_event(self,event_type,title,severity,details):
        sev=str(severity).upper()
        try:
            self.ledger.add_block(event_type=str(event_type),details={'title':title,**(details if isinstance(details,dict) else {'details':str(details)})},severity=sev,source='NEON EWS')
        except Exception as e: self._log(f'[LEDGER ERROR] {e}','critical')
        if hasattr(self,'ledger_status'): self.refresh_ledger()
    def verify_ledger(self):
        result=self.ledger.verify(); ok=getattr(result,'ok',getattr(result,'valid',False)); msg=str(result)
        self.ledger_status.configure(text=f'Integrity verification: {"VALID" if ok else "FAILED"}\nBlocks: {len(self.ledger)}\n{msg}',fg=self.GREEN if ok else self.RED); self.refresh_ledger()
    def refresh_ledger(self):
        if not hasattr(self,'ledger_tree'):return
        for i in self.ledger_tree.get_children(): self.ledger_tree.delete(i)
        for b in self.ledger.get_blocks(limit=200): self.ledger_tree.insert('','end',values=(b.index,b.iso_time,b.event_type,b.severity,b.hash[:48]+'…'))
        if hasattr(self,'ledger_status'):
            self.ledger_status.configure(text=f'Blocks in ledger: {len(self.ledger)}\nLedger file: {self.ledger.path}\nHead anchor: {self.ledger.head_path}',fg=self.CYAN)
    def _log(self,text,tag='system'):
        if not hasattr(self,'log'):return
        self.log.configure(state='normal'); self.log.insert('end',text+'\n',tag); self.log.see('end'); self.log.configure(state='disabled')
    def _feed_log(self,text):
        if not hasattr(self,'feed_log'):return
        self.feed_log.configure(state='normal'); self.feed_log.insert('end',text+'\n'); self.feed_log.see('end'); self.feed_log.configure(state='disabled')
    def close(self):
        self.stop_monitor()
        if self.honeypots.active:
            if messagebox.askyesno('Remove honeypots?','Remove the generated honeypot folder before closing?'): self.remove_honeypots()
        self.root.destroy()

if __name__=='__main__':
    root=tk.Tk(); app=NEONApp(root); root.mainloop()
