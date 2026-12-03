/* SPDX-License-Identifier: GPL-2.0-or-later */
#if !defined(CONFIG_750D) || !defined(CONFIG_750D_110) || !defined(CONFIG_750D_CAPTURE_TRACE)
#error "Event journal menu requires the reviewed 750D 1.1.0 diagnostic core"
#endif
#include "dryos.h"
#include "menu.h"
#include "notify_box.h"
#include "fio-ml.h"
#include "750d_event_trace.h"

struct trace_file {
    FILE *file;
    char path[64];
    unsigned opened;
};
/* Lazy open: the export function has already pinned a stopped journal before
 * this callback runs. No file is created for an active/busy journal. */
static int trace_file_write(void *ctx, const void *data, unsigned bytes)
{
    struct trace_file *f=ctx;
    if (!f->opened) {
        unsigned i;
        uint32_t size;
        for (i=0;i<10000;i++) {
            snprintf(f->path,sizeof(f->path),"ML/LOGS/EVF%04u.BIN",i);
            /* Preserve zero-byte files as well as nonempty previous logs. */
            if (FIO_GetFileSize(f->path,&size)==0 || is_dir(f->path)) continue;
            f->file=FIO_CreateFile(f->path);
            if (!f->file) return -1; /* documented wrapper null-error contract */
            f->opened=1;
            break;
        }
        if (!f->opened) return -1;
    }
    return FIO_WriteFile(f->file,data,bytes);
}
static MENU_SELECT_FUNC(trace_start)
{
    if (ml750d_trace_request(64)==0) NotifyBox(2000,"Event log armed");
    else NotifyBox(2000,"Event log busy");
}
static MENU_SELECT_FUNC(trace_cancel)
{
    ml750d_trace_cancel();
    NotifyBox(2000,"Event log stopped");
}
static MENU_SELECT_FUNC(trace_save)
{
    struct trace_file f={0};
    struct ml750d_trace_writer writer={&f,trace_file_write};
    uint32_t written=0, size=0;
    int result=ml750d_trace_export(&writer,&written);
    if (f.opened) FIO_CloseFile(f.file);
    if (result==0 && f.opened && written==sizeof(struct ml750d_event_trace) &&
        FIO_GetFileSize(f.path,&size)==0 && size==written) {
        NotifyBox(3000,"Saved %s",f.path);
    } else if (result==ML750D_TRACE_EXPORT_BUSY) {
        NotifyBox(3000,"Stop the event log first");
    } else {
        /* Keep a partial file for diagnosis; do not report success or erase it. */
        NotifyBox(3000,"Event log save failed");
    }
}
static MENU_UPDATE_FUNC(trace_status)
{
    struct ml750d_trace_status status;
    ml750d_trace_get_status(&status);
    MENU_SET_VALUE("%u/%u events",status.count,status.limit);
    if (status.exporting) MENU_SET_RINFO("Saving");
    else if (status.state==ML750D_TRACE_ARMED) MENU_SET_RINFO("Armed");
    else if (status.state==ML750D_TRACE_RUNNING) MENU_SET_RINFO("Recording");
    else if (status.state==ML750D_TRACE_STOPPED && status.reason==ML750D_TRACE_FULL) MENU_SET_RINFO("Full");
    else if (status.state==ML750D_TRACE_STOPPED && status.reason!=ML750D_TRACE_MANUAL) MENU_SET_RINFO("Stopped early");
    else if (status.state==ML750D_TRACE_STOPPED) MENU_SET_RINFO("Stopped");
    else MENU_SET_RINFO("Off");
}
static struct menu_entry trace_menu[]={
    {.name="Event journal",.select=menu_open_submenu,.update=trace_status,
     .help="Research diagnostics. Records events and addresses; no image capture.",
     .children=(struct menu_entry[]) {
        {.name="Start event log",.select=trace_start,
         .help="Record up to 64 event pairs in memory. Stops automatically."},
        {.name="Stop event log",.select=trace_cancel,
         .help="Stop recording. No file is written."},
        {.name="Save stopped log",.select=trace_save,
         .help="Save a stopped log to a new numbered file in ML/LOGS."},
        MENU_EOL,
     }},
};
static void trace_menu_init(void *unused)
{
    (void)unused;
    menu_add("Debug",trace_menu,COUNT(trace_menu));
}
/* Registration only: no arming, address sampling or filesystem access here. */
INIT_FUNC("750d_event_journal",trace_menu_init);
